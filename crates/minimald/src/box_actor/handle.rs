use super::*;

/// The host the actor last published. Handles read it directly so a listing never waits on a
/// parked actor's mailbox. The actor refreshes it after every message ([`BoxActor::publish_host`]).
pub(crate) type HostSlot = Arc<std::sync::Mutex<Option<AttrsProbe>>>;

/// Set by a forced stop before it queues its message. A graceful stop in its grace period reads
/// it and sends SIGKILL at once. The actor clears it once a stop has signalled the box.
pub(crate) type StopForce = Arc<std::sync::atomic::AtomicBool>;

/// Empties a [`HostSlot`] when the actor ends, including by panic, so no stale host or sender
/// outlives it.
pub(super) struct ClearSlotOnExit(pub(super) HostSlot);

impl Drop for ClearSlotOnExit {
    fn drop(&mut self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// A host's attrs and nothing else, so holders of a [`BoxHandle`] cannot kill, attach to or rename
/// the host.
#[derive(Debug, Clone)]
pub(crate) struct AttrsProbe(pub(super) crate::box_runtime::HostHandle);

impl AttrsProbe {
    async fn get_attrs(&self) -> Result<HostAttrs, ()> {
        self.0.get_attrs().await
    }
}

#[derive(Debug, Clone)]
pub struct BoxHandle(
    pub(super) crate::traced::Sender<BoxMessage>,
    pub(super) CancellationToken,
    pub(super) HostSlot,
    pub(super) StopForce,
);

impl BoxHandle {
    #[must_use]
    pub fn downgrade(&self) -> WeakBoxHandle {
        WeakBoxHandle(
            self.0.downgrade(),
            self.1.clone(),
            Arc::clone(&self.2),
            Arc::clone(&self.3),
        )
    }

    /// Whether this box is being destroyed. Set after the destroy hooks run and before the host
    /// is stopped, so a command the destroy ends can see why.
    #[must_use]
    pub fn is_destroying(&self) -> bool {
        self.1.is_cancelled()
    }

    /// Cancelled when this box's destroy starts. Cancelling this child token does not destroy
    /// the box.
    #[must_use]
    pub fn destroy_signal(&self) -> CancellationToken {
        self.1.child_token()
    }

    pub async fn composition(&self) -> Result<Option<Arc<Composition>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::GetComposition(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Serializes `WorkspaceAttachmentsTarZst` RPCs, which accumulate attachments in a fixed
    /// per-session directory.
    pub async fn attachments_upload_lock(&self) -> Result<Arc<Mutex<()>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::GetAttachmentsUploadLock(send))
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Serializes `WorkspaceHookScriptsTarZst` RPCs like [`Self::attachments_upload_lock`].
    pub async fn hook_scripts_upload_lock(&self) -> Result<Arc<Mutex<()>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::GetHookScriptsUploadLock(send))
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Marks one `WorkspaceFilesTarZst` upload as started (true) or finished (false). Every
    /// accepted `true` needs exactly one `false`. A `true` returns once the actor has applied it,
    /// so an attach racing the upload sees it. A `true` into a session that is no longer
    /// unconfigured gives `PermissionDenied` and marks nothing.
    pub async fn set_workspace_upload_in_flight(
        &self,
        in_flight: bool,
    ) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::SetWorkspaceUploadInFlight(in_flight, send))
            .await;
        match recv.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "session is already configured; a workspace upload is accepted \
                 only while the session is being created",
            )),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            )),
        }
    }

    /// The `false` half of [`Self::set_workspace_upload_in_flight`] for callers that cannot await,
    /// such as a `Drop`. It is enqueued synchronously when the mailbox has room, so it is ordered
    /// ahead of later sends. A full mailbox hands it to a detached task.
    pub fn end_workspace_upload_detached(&self) {
        let (send, _) = oneshot::channel();
        let msg = BoxMessage::SetWorkspaceUploadInFlight(false, send);
        if let Err(mpsc::error::TrySendError::Full(msg)) = self.0.try_send(msg)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let sender = self.0.clone();
            runtime.spawn(async move {
                let _ = sender.send(msg).await;
            });
        }
    }

    /// Starts a background package build and returns its event stream, which closes when the build
    /// ends. A `Draft` session gives `InvalidInput`.
    pub async fn start_build(
        &self,
        rebuild: bool,
        pkgs: Vec<String>,
    ) -> Result<mpsc::Receiver<BuildUpdate>, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::StartBuild {
                rebuild,
                pkgs,
                reply,
            })
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })?
    }

    /// Starts a background check run and returns its result stream, which closes when the run ends.
    /// A `Draft` session gives `InvalidInput`.
    pub(crate) async fn start_check(
        &self,
        opts: CheckOpts,
    ) -> Result<mpsc::Receiver<CheckUpdate>, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::StartCheck { opts, reply }).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })?
    }

    /// Starts a background materialize run and returns its stream. An unknown output name gives
    /// `NotFound` and a `Draft` session gives `InvalidInput`.
    pub async fn start_materialize(
        &self,
        opts: MaterializeOpts,
    ) -> Result<mpsc::Receiver<MaterializeUpdate>, std::io::Error> {
        let (reply, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::StartMaterialize { opts, reply })
            .await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })?
    }

    /// Callers race actor death, so a dead actor maps to `NotConnected`.
    pub async fn paths(&self) -> Result<BoxPaths, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::GetPaths(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }
    /// `None` for a box without a host, a dead host, or a host that misses
    /// [`HOST_PROBE_TIMEOUT`]. Reads the host slot, not the mailbox, because an actor parked in a
    /// long message would otherwise hold every `min ls` for the full probe deadline.
    pub async fn get_attrs(&self) -> Option<HostAttrs> {
        let host = self
            .2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        probe_host(host?.get_attrs()).await
    }

    /// A stop and the end of the entrypoint take the host out before signalling the box's
    /// processes, so a command they end can see why.
    #[must_use]
    pub(crate) fn has_host(&self) -> bool {
        self.2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    #[cfg(test)]
    pub(crate) fn start_destroy_for_test(&self) {
        self.1.cancel();
    }

    #[cfg(test)]
    pub(crate) fn take_host_for_test(&self) {
        self.2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    #[cfg(test)]
    pub(crate) fn put_host_for_test(&self, host: crate::box_runtime::HostHandle) {
        *self
            .2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(AttrsProbe(host));
    }

    /// Test-only: returns once the actor is inside the park.
    #[cfg(test)]
    pub(crate) async fn park_for(&self, d: std::time::Duration) {
        let (entered, entered_recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a gone actor cannot be parked, and the recv below says so"
        )]
        let _ = self.0.send(BoxMessage::Park(d, entered)).await;
        entered_recv
            .await
            .expect("the session actor should enter the park");
    }

    /// `Unchecked` when the report cannot be computed, `Unavailable` for a `Draft` box or a dead
    /// actor. Never an error, so the removal gate renders either way.
    pub async fn workspace_at_risk(&self) -> minimald_rpc::SessionDeltaResponse {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::GetWorkspaceDelta(send)).await;
        recv.await
            .unwrap_or(minimald_rpc::SessionDeltaResponse::Unavailable)
    }
    pub async fn get_screen(&self) -> Option<minimald_rpc::ScreenSnapshot> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::GetHostScreen(send)).await;
        recv.await.ok().flatten()
    }

    /// Awaits the hooks so a departing binding does not race its own teardown. A dead actor has no
    /// box to run them against and is ignored.
    pub async fn run_detach_hooks(&self) {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::RunDetachHooks(send)).await;
        let _ = recv.await;
    }

    pub async fn context(&self) -> Result<mctx::Context, String> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::MakeContext(send)).await;
        recv.await
            .unwrap_or_else(|_| Err("session actor is gone".to_string()))
    }

    /// The spec hash of every package this session's project needs, resolved against the
    /// `minimal.toml` currently in its worktree. Spec hashes, not `BuildSpecRef`s, because a ref
    /// only means something against the graph it was resolved in. See
    /// [`mctx::Context::needed_packages`].
    ///
    /// Runs on the blocking pool because the resolve evaluates nickel and builds a graph.
    pub async fn needed_packages(&self) -> Result<HashSet<SpecHash>, String> {
        let mut ctx = self.context().await?;
        // `mctx::Error` isn't `Send` (it carries nickel-language types), so it
        // is rendered to a string inside the task.
        crate::traced::spawn_blocking(move || ctx.needed_packages().map_err(|e| e.to_string()))
            .await
            .map_err(|e| format!("resolving needed packages: {e}"))?
    }

    /// The in-memory record held by the live actor, not the on-disk one.
    pub(crate) async fn record(&self) -> Result<Record, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::GetRecord(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    pub(crate) async fn net_switch(
        &self,
    ) -> Result<Arc<Mutex<crate::net::SwitchClient>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::GetNetSwitch(send)).await;
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Publishes `port` at runtime, as the in-box `min net expose` requests, decided against
    /// `dynamic_ingress`. A dead actor is `ActorGone`, not `Publish`, because no publish was
    /// attempted.
    pub(crate) async fn expose_dynamic(
        &self,
        port: u16,
    ) -> Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self
            .0
            .send(BoxMessage::ExposeDynamic { port, reply: send })
            .await;
        match recv.await {
            Ok(reply) => reply,
            Err(_) => Err(crate::net::policy::ExposeFailure::ActorGone { port }),
        }
    }

    /// Tells the actor it took a shared-address port over, so it binds the port's forward if its
    /// box is running. Not answered: a box that is gone, stopped or no longer the holder binds
    /// nothing, and the port is bound at the holder's next attach.
    #[cfg(target_os = "linux")]
    pub(crate) async fn bind_handed_port(&self, address: std::net::Ipv4Addr, port: u16) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an actor that is gone has no box to bind the port for"
        )]
        let _ = self
            .0
            .send(BoxMessage::BindHandedPort { address, port })
            .await;
    }

    /// Tells the actor its publish moved from `from` to `to`, so it binds `ports` at `to`, unbinds
    /// their forwards at `from`, and moves the forwards its `min net expose` bound, if its box is
    /// running. Not answered: a box that is gone or stopped has no forward to move.
    #[cfg(target_os = "linux")]
    pub(crate) async fn publish_moved(
        &self,
        from: std::net::Ipv4Addr,
        to: std::net::Ipv4Addr,
        ports: Vec<u16>,
    ) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an actor that is gone has no box to move the forwards for"
        )]
        let _ = self
            .0
            .send(BoxMessage::PublishMoved { from, to, ports })
            .await;
    }

    /// Continues a parked port-publish ask with the human's answer, or its absence. Sent by the
    /// task [`BoxActor::route_ask`] spawned. A message that does not land is the normal end of a
    /// late answer, because a stopped box answered its asks fail-closed.
    pub(crate) async fn ask_answered(&self, id: AskId, port: u16, answer: impl Into<AskEnd>) {
        let answer = answer.into();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the session may already be gone; its asks were answered fail-closed then"
        )]
        let _ = self
            .0
            .send(BoxMessage::AskAnswered { id, port, answer })
            .await;
    }

    /// Test-only: the ids and ports of the asks still parked on a human, in route order.
    #[cfg(test)]
    pub(crate) async fn pending_ask_ids(&self) -> Vec<(AskId, u16)> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; an empty peek is the honest answer then"
        )]
        let _ = self.0.send(BoxMessage::PeekPendingAsks(send)).await;
        // A dead actor has no asks parked: `stop_running` answered them all fail-closed.
        recv.await.unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) async fn ingress_cells(
        &self,
    ) -> Option<(
        crate::net::provider::RuntimeIngress,
        crate::net::listeners::BoxPublications,
    )> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self.0.send(BoxMessage::PeekIngressCells(send)).await;
        recv.await.ok()
    }

    /// The live dynamic-ingress mappings published at runtime, as `min session policy` lists them.
    pub(crate) async fn live_ingress(&self) -> Result<LiveIngressRows, std::io::Error> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self.0.send(BoxMessage::LiveIngress(send)).await;
        #[expect(
            clippy::map_err_ignore,
            reason = "a closed oneshot carries no cause beyond the actor being gone"
        )]
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// Whether this daemon opted out of the deny-all egress default.
    pub(crate) async fn deny_all_opt_out(&self) -> Result<bool, std::io::Error> {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the actor may already be gone; the recv below reports that"
        )]
        let _ = self.0.send(BoxMessage::GetDenyAllOptOut(send)).await;
        #[expect(
            clippy::map_err_ignore,
            reason = "a closed oneshot carries no cause beyond the actor being gone"
        )]
        recv.await.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "session actor is gone")
        })
    }

    /// `Ok(None)` means the composition finalized and the session is now `Active`.
    /// `Ok(Some(response))` means the client must gate the returned items and send a verdict.
    /// `AlreadyExists` if the loadout is already configured.
    pub(crate) async fn configure_loadout(
        &self,
        contribution: WireContribution,
    ) -> Result<Option<ContributionResponse>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::ConfigureLoadout(contribution, send))
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    pub(crate) async fn prepare_build_boxes(
        &self,
        request: minimald_rpc::PrepareBuildBoxesRequest,
    ) -> Result<minimald_rpc::PrepareBuildBoxesResponse, String> {
        let (send, recv) = oneshot::channel();
        drop(
            self.0
                .send(BoxMessage::PrepareBuildBoxes(request, send))
                .await,
        );
        recv.await
            .unwrap_or_else(|_| Err("session actor is gone".to_string()))
    }

    /// On success the record goes from `Pending` to `Materializing` and the reply is
    /// [`BoxStep::Materialized`]. The session is not attachable until the client uploads attachments
    /// and calls `FinalizeSession`. Structured failures come back as [`BoxStep::Fault`]. A dead
    /// actor maps to `NotConnected`, which the caller reads as unknown-session.
    pub(crate) async fn submit_verdict(
        &self,
        verdict: ContributionVerdict,
    ) -> Result<BoxStep, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::SubmitVerdict(Box::new((verdict, send))))
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Gated on the attachments-ready marker written by a completed `WorkspaceAttachmentsTarZst` upload.
    /// Idempotent on an `Active` session. See [`BoxActor::finalize`].
    pub(crate) async fn finalize(
        &self,
    ) -> Result<minimald_rpc::FinalizeSessionResponse, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::Finalize(send)).await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Deletes a `Draft` session's on-disk record and stops the actor. `InvalidInput` if the
    /// session is `Active`.
    pub(crate) async fn abort(&self) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::Abort(send)).await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Whether this session blocks an unforced daemon shutdown: it awaits a contribution verdict
    /// mid create flow, or hosts a live shell.
    pub(crate) async fn is_busy(&self) -> bool {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::IsBusy(send)).await;
        recv.await.unwrap_or(false)
    }

    /// Test-only: returns once the actor is in the hold (see [`BoxMessage::HoldUntil`]).
    #[cfg(test)]
    pub(crate) async fn hold_for_test(&self) -> oneshot::Sender<()> {
        let (entered, entered_recv) = oneshot::channel();
        let (release, release_recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a dead actor fails the recv below"
        )]
        let _ = self
            .0
            .send(BoxMessage::HoldUntil(entered, release_recv))
            .await;
        entered_recv
            .await
            .expect("the session actor should enter the hold");
        release
    }

    #[cfg(test)]
    pub(crate) async fn until_queued(&self, n: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while self.0.queued() < n {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{n} messages never queued in the session's mailbox"));
    }

    #[cfg(test)]
    pub(crate) async fn check_packages_at_finalize(&self, deadline: std::time::Duration) {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a dead actor fails the recv below"
        )]
        let _ = self
            .0
            .send(BoxMessage::CheckPackagesAtFinalize(deadline, send))
            .await;
        recv.await.expect("the session actor should ack the switch");
    }

    #[cfg(test)]
    pub(crate) async fn forget_composed_graph_names(&self) {
        let (send, recv) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a dead actor fails the recv below"
        )]
        let _ = self
            .0
            .send(BoxMessage::ForgetComposedGraphNames(send))
            .await;
        recv.await.expect("the session actor should ack the drop");
    }

    /// Test-only: bumps the refcount rather than moving the composition, so the lifecycle is
    /// undisturbed.
    #[cfg(test)]
    pub(crate) async fn peek_composition(&self) -> Option<Arc<Composition>> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::PeekComposition(send)).await;
        recv.await.ok().flatten()
    }

    /// A name collision gives `AlreadyExists`. The actor also relinks its PTask hostname.
    pub(crate) async fn rename(&self, new_name: String) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::Rename(new_name, send)).await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is gone",
            ))
        })
    }

    /// Kills the host, withdraws the hostname and stops the actor, keeping the on-disk record. A
    /// dead actor reads as success.
    pub(crate) async fn stop(&self) {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::Stop(send)).await;
        let _ = recv.await;
    }

    /// Kills the host, deletes the on-disk record and stops the actor. A dead actor reads as `Ok`,
    /// because whatever terminated it already ran its teardown. Returns one line per failed
    /// `on_destroy` hook.
    pub(crate) async fn destroy(&self) -> Result<Vec<String>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::Destroy(send)).await;
        recv.await.unwrap_or(Ok(Vec::new()))
    }

    /// [`Self::destroy`], only if the session has not finished activating. `Ok(None)` when it had.
    /// The actor decides after whatever is ahead of this in its mailbox, a finalize in flight
    /// included.
    pub(crate) async fn destroy_if_unfinalized(
        &self,
    ) -> Result<Option<Vec<String>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self.0.send(BoxMessage::DestroyIfUnfinalized(send)).await;
        recv.await.unwrap_or(Ok(Some(Vec::new())))
    }

    /// Launches a host with nothing bound to it if the box has none running.
    ///
    /// For callers that need the session's sandbox rather than its terminal: an SSH exec runs
    /// inside the sandbox, so the session process whose namespaces it joins has to exist.
    ///
    /// # Errors
    ///
    /// [`AttachError::BoxPending`] on a session that is not yet `Active`,
    /// and [`AttachError::SpawnFailed`] if the host cannot be launched or the
    /// session actor is gone.
    pub async fn ensure_host(
        &self,
        conn_username: String,
    ) -> Result<box_runtime::HostHandle, AttachError> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::EnsureHost(send, self.clone(), conn_username))
            .await;
        match recv.await {
            Ok(result) => result,
            Err(_) => Err(AttachError::SpawnFailed(std::io::Error::other(
                "session actor terminated before the host could be launched",
            ))),
        }
    }

    /// Registers a forward relay so the box aborts it at teardown. The outcome is ignored
    /// because a send error means the actor is gone and the forward ends with it.
    pub async fn track_forward(&self, forward: tokio::task::AbortHandle) {
        let _ = self.0.send(BoxMessage::TrackForward(forward)).await;
    }

    /// `attacher` is the attaching connection's liveness: while the session
    /// is still unconfigured, only its creating connection may attach.
    pub async fn attach(
        &self,
        conn_username: String,
        channel: Channel<Msg>,
        config: ChannelConfig,
        attacher: Option<std::sync::Weak<()>>,
    ) -> Result<(), AttachError> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .0
            .send(BoxMessage::Attach(
                send,
                self.clone(),
                conn_username,
                channel,
                config,
                attacher,
            ))
            .await;
        // A dead actor drops the reply sender. Report that as an attach error instead of panicking
        // the worker.
        match recv.await {
            Ok(result) => result,
            Err(_) => Err(AttachError::SpawnFailed(std::io::Error::other(
                "session actor terminated before the attach completed",
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WeakBoxHandle(
    pub(super) crate::traced::WeakSender<BoxMessage>,
    pub(super) CancellationToken,
    pub(super) HostSlot,
    pub(super) StopForce,
);

impl WeakBoxHandle {
    #[must_use]
    pub fn upgrade(&self) -> Option<BoxHandle> {
        Some(BoxHandle(
            self.0.upgrade()?,
            self.1.clone(),
            Arc::clone(&self.2),
            Arc::clone(&self.3),
        ))
    }

    /// Test-only: a handle whose actor is already gone, so `upgrade` yields `None`.
    #[cfg(test)]
    pub(crate) fn dangling() -> Self {
        let (tx, _rx) = crate::traced::channel::<BoxMessage>(1);
        let weak = tx.downgrade();
        drop(tx);
        Self(
            weak,
            CancellationToken::new(),
            HostSlot::default(),
            StopForce::default(),
        )
    }

    /// Test-only: a stand-in actor that answers each expose request with the next of `answers`.
    /// Requests past them drop the reply channel, the dead-actor path.
    #[cfg(test)]
    pub(crate) fn answering(
        answers: Vec<Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>>,
    ) -> Self {
        let (tx, mut rx) = crate::traced::channel::<BoxMessage>(1);
        let weak = tx.downgrade();
        crate::traced::spawn(async move {
            // Without a live sender the channel closes and the asker's `upgrade()` fails.
            let _hold = tx;
            let mut answers = answers.into_iter();
            while let Some((message, _span)) = rx.recv().await {
                // Past the script `reply` drops unanswered, which the asker types as the actor
                // being gone.
                if let BoxMessage::ExposeDynamic { reply, .. } = message
                    && let Some(answer) = answers.next()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the asker whose request was answered is the env \
                                  channel, which has no use for a send receipt"
                    )]
                    let _ = reply.send(answer);
                }
            }
        });
        Self(
            weak,
            CancellationToken::new(),
            HostSlot::default(),
            StopForce::default(),
        )
    }
}
