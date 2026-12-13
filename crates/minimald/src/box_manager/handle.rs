//! The handles other actors hold to reach the [`BoxManager`](super::BoxManager) actor.

use std::collections::HashSet;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::RwLock;

use boxes::SessionId;
use common::SpecHash;
use tokio_util::sync::CancellationToken;

use super::{
    BoxInfo, BoxKeyPredicate, BoxManagerError, CreateSessionMsg, ManagerMessage, Responder,
};
use crate::box_actor::BoxHandle;

/// The handle to the session manager.
#[derive(Debug, Clone)]
pub struct BoxManagerHandle {
    pub(super) sender: crate::traced::Sender<ManagerMessage>,
    pub(super) in_shutdown: CancellationToken,
    /// The ids of the manager's `sessions.manager` root. A message the daemon sends by itself
    /// joins this trace when no request's span is current.
    #[cfg(target_os = "linux")]
    pub(super) lifetime: crate::traced::Caller,
    /// The actor's shared PTask hostname registry, so host-side proxies resolve `Host:` headers
    /// without a round-trip through the actor mainloop.
    #[cfg(target_os = "linux")]
    pub(super) hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
    /// The forwarder's range walk, set at init when the daemon publishes through the host's
    /// forwarder. Empty on a native daemon.
    #[cfg(target_os = "linux")]
    pub(super) range_walk: Arc<std::sync::OnceLock<Arc<super::RangeWalk>>>,
    /// The actor's lease book, held only so a test can put this daemon in the state of one whose
    /// deferred probe is still walking.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) loopback: Arc<crate::net::dns::LoopbackLeaseBook>,
}

/// A non-owning handle to the [`BoxManager`](super::BoxManager) actor, for per-session machinery
/// such as a session's [`Binding`](crate::box_runtime) that must not keep the actor alive.
#[derive(Debug, Clone)]
pub struct WeakBoxManagerHandle {
    pub(super) sender: crate::traced::WeakSender<ManagerMessage>,
    pub(super) in_shutdown: CancellationToken,
    #[cfg(target_os = "linux")]
    pub(super) lifetime: crate::traced::Caller,
    /// Holding the registry `Arc` does not keep the actor alive, only live senders do.
    #[cfg(target_os = "linux")]
    pub(super) hostnames: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
    #[cfg(target_os = "linux")]
    pub(super) range_walk: Arc<std::sync::OnceLock<Arc<super::RangeWalk>>>,
    #[cfg(all(test, target_os = "linux"))]
    pub(super) loopback: Arc<crate::net::dns::LoopbackLeaseBook>,
}

impl WeakBoxManagerHandle {
    /// Promotes to a strong [`BoxManagerHandle`], or `None` if the manager actor
    /// has already shut down (all strong senders dropped).
    #[must_use]
    pub fn upgrade(&self) -> Option<BoxManagerHandle> {
        Some(BoxManagerHandle {
            sender: self.sender.upgrade()?,
            in_shutdown: self.in_shutdown.clone(),
            #[cfg(target_os = "linux")]
            lifetime: self.lifetime,
            #[cfg(target_os = "linux")]
            hostnames: Arc::clone(&self.hostnames),
            #[cfg(target_os = "linux")]
            range_walk: Arc::clone(&self.range_walk),
            #[cfg(all(test, target_os = "linux"))]
            loopback: Arc::clone(&self.loopback),
        })
    }
}

/// A non-owning handle to one session, for downstream actors such as
/// [`Binding`](crate::box_runtime).
#[derive(Debug, Clone)]
pub struct BoxControl {
    pub(super) manager: WeakBoxManagerHandle,
    pub(super) id: SessionId,
}

impl BoxControl {
    #[must_use]
    pub fn new(manager: WeakBoxManagerHandle, id: SessionId) -> Self {
        Self { manager, id }
    }

    /// Requests the manager delete this session. Errors if the manager has shut down or the
    /// delete fails.
    pub async fn destroy(&self) -> Result<(), BoxManagerError> {
        match self.manager.upgrade() {
            Some(mngr) => mngr.delete_session(self.id).await.map(drop),
            None => Err(BoxManagerError::new(
                std::io::ErrorKind::NotConnected,
                "sessions manager is gone",
            )),
        }
    }

    /// Reports that a binding has left a session that outlives it, so the session runs its
    /// `on_detach` hooks. Returns nothing: a manager or session that is already gone leaves no
    /// hooks to run.
    pub async fn detached(&self) {
        let Some(mngr) = self.manager.upgrade() else {
            return;
        };
        match mngr.get_session(BoxKeyPredicate::Id(self.id)).await {
            Ok(Some(session)) => session.run_detach_hooks().await,
            Ok(None) => {}
            Err(e) => tracing::warn!(
                error = %e,
                session = %self.id,
                "could not reach the session to run its detach hooks",
            ),
        }
    }
}

impl BoxManagerHandle {
    /// Whether a shutdown is under way. Set before the shutdown stops any session, so a command
    /// it ends can still see why.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.in_shutdown.is_cancelled()
    }

    #[must_use]
    pub fn downgrade(&self) -> WeakBoxManagerHandle {
        WeakBoxManagerHandle {
            sender: self.sender.downgrade(),
            in_shutdown: self.in_shutdown.clone(),
            #[cfg(target_os = "linux")]
            lifetime: self.lifetime,
            #[cfg(target_os = "linux")]
            hostnames: Arc::clone(&self.hostnames),
            #[cfg(target_os = "linux")]
            range_walk: Arc::clone(&self.range_walk),
            #[cfg(all(test, target_os = "linux"))]
            loopback: Arc::clone(&self.loopback),
        }
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn hostnames(&self) -> Arc<RwLock<crate::net::dns::HostnameRegistry>> {
        Arc::clone(&self.hostnames)
    }

    /// Test-only: sets the range verdict back to [`crate::net::dns::RangeVerdict::Pending`] and
    /// restarts the verdict deadline, so the window is the full
    /// [`crate::net::dns::HAND_VERDICT_WAIT`].
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn hold_range_verdict_pending(&self) {
        self.loopback
            .set_range_verdict(crate::net::dns::RangeVerdict::Pending);
        self.loopback
            .reset_hand_verdict_deadline(crate::net::dns::HAND_VERDICT_WAIT.as_millis() as u64);
    }

    /// Walks the reserved local range again through the host's forwarder and lands what it
    /// finds. A present landing moves every box at the `127.0.0.1` interim onto its range
    /// address, so a host that gained the range after the daemon started publishes the next box
    /// in it without a VM restart. An absent landing moves every box in the range back onto the
    /// interim, because the range can go away under a running VM.
    ///
    /// `None` on a native daemon, whose own loopback is the publish surface.
    #[cfg(target_os = "linux")]
    pub(crate) async fn session_start_range_walk(&self) -> Option<super::RangeWalkAnswer> {
        let walk = Arc::clone(self.range_walk.get()?);
        Some(walk.session_start().await)
    }

    /// Test-only: installs `walk` as a stand-in for the host forwarder's bind of the reserved
    /// local range, so [`Self::session_start_range_walk`] answers from it. Panics if a walk is
    /// already installed.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn install_range_walk_standin(
        &self,
        walk: impl Fn() -> crate::net::loopback::RangeProbe + Send + Sync + 'static,
    ) {
        let walk = super::RangeWalk::new(
            super::RangeWalkSource::StandIn(Arc::new(walk)),
            Arc::clone(&self.loopback),
            Arc::clone(&self.hostnames),
        );
        assert!(
            self.range_walk.set(Arc::new(walk)).is_ok(),
            "a range walk is already installed on this daemon"
        );
    }

    /// Test-only: lands `verdict` with the state change and re-publishes the deferred walk runs.
    /// Closes the window [`Self::hold_range_verdict_pending`] opens.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn land_range_verdict(&self, verdict: crate::net::dns::RangeVerdict) {
        super::land_range_verdict(&self.loopback, &self.hostnames, verdict);
    }

    /// Test-only: the daemon's answerer lease book, for tests that drive a landing's draw and
    /// apply apart, between which a box can die.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn loopback_book(&self) -> &std::sync::Arc<crate::net::dns::LoopbackLeaseBook> {
        &self.loopback
    }

    /// Test-only: moves the daemon's verdict deadline to `millis` from now.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn reset_hand_verdict_deadline(&self, millis: u64) {
        self.loopback.reset_hand_verdict_deadline(millis);
    }

    /// How many registrations wait on the range verdict
    /// ([`crate::net::dns::LoopbackLeaseBook::verdict_waiters`]).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn verdict_waiters(&self) -> usize {
        self.loopback.verdict_waiters()
    }

    /// Enqueues the resume of every active session restored from the store and returns the
    /// future that answers with how many actors it started. The message is in the mailbox when
    /// this returns, so any message sent after it is served once the resume has registered the
    /// restored names. It is a message rather than part of
    /// [`BoxManager::init`](super::BoxManager::init) so the test harness, which builds the manager
    /// without `Server::run`, can open a window such as a pending range verdict before the resume.
    #[cfg(target_os = "linux")]
    pub async fn enqueue_resume_active_sessions(
        &self,
    ) -> impl Future<Output = Result<usize, BoxManagerError>> + Send + 'static {
        let (send, recv) = Responder::channel();
        // At daemon start no request's span is current, so join the manager root's trace.
        let caller = crate::traced::caller_context().or(self.lifetime);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a closed manager is the one way the send can fail, and the recv \
                      reports it — the send's own receipt has nothing to add"
        )]
        let _ = self
            .sender
            .send_from(ManagerMessage::ResumeActive(send), caller)
            .await;
        async move { recv.await.expect("corresponding sessions manager is dead") }
    }

    /// [`Self::enqueue_resume_active_sessions`], awaited: starts the actor
    /// of every active session restored from the store and returns how many
    /// it started.
    #[cfg(target_os = "linux")]
    pub async fn resume_active_sessions(&self) -> Result<usize, BoxManagerError> {
        self.enqueue_resume_active_sessions().await.await
    }

    /// Lists the sessions known to this (minimald) instance.
    pub async fn list(&self) -> Result<Vec<BoxInfo>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.sender.send(ManagerMessage::List(send)).await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// How many session actors are live. See
    /// [`ManagerMessage::RunningCount`].
    #[cfg(test)]
    pub(crate) async fn running_count(&self) -> usize {
        let (send, recv) = Responder::channel();
        let _ = self.sender.send(ManagerMessage::RunningCount(send)).await;
        recv.await
            .expect("corresponding sessions manager is dead")
            .expect("counting live actors cannot fail")
    }

    /// Reads a session's persisted composition snapshot.
    ///
    /// Unlike [`Self::get_session`] this never starts the session's actor. `None` for an unknown
    /// session and for one with no snapshot.
    pub async fn get_composition(
        &self,
        pred: BoxKeyPredicate,
    ) -> Result<Option<boxes::core::compose::Composition>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::GetComposition(pred, send))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// Gets the session record which corresponds to the given predicate.
    pub async fn get_record(
        &self,
        pred: BoxKeyPredicate,
    ) -> Result<Option<boxes::Record>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::GetRecord(pred, send))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// Creates a session from the given config, returning its id. The session is live but
    /// unconfigured until [`configure_loadout`] runs against the id.
    ///
    /// `username` is the authenticated SSH user from the connection context;
    /// pass `None` for non-SSH callers (e.g. in-process daemon callers and
    /// tests).
    ///
    /// [`configure_loadout`]: crate::box_actor::BoxHandle::configure_loadout
    pub async fn create_session(
        &self,
        config: minimald_rpc::BoxConfig,
        username: Option<String>,
    ) -> Result<SessionId, BoxManagerError> {
        self.create_session_by(config, username, None).await
    }

    /// [`Self::create_session`] for a session created over a connection. While `creator`, that
    /// connection's liveness, still upgrades, an attach to the unconfigured session is refused
    /// (the `Draft` shortcut in `BoxActor::attach`). It is passed at creation so the actor never
    /// exists without it.
    pub async fn create_session_by(
        &self,
        config: minimald_rpc::BoxConfig,
        username: Option<String>,
        creator: Option<std::sync::Weak<()>>,
    ) -> Result<SessionId, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::CreateSession(Box::new(CreateSessionMsg {
                config,
                username,
                creator,
                responder: send,
            })))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// The union of what every active session needs: the spec hash of each package
    /// reachable from any session's tasks, stack, or `[session]` block.
    ///
    /// Resolving a session brings its actor up if it isn't running, exactly as
    /// [`get_session`](Self::get_session) does.
    pub async fn needed_packages(&self) -> Result<HashSet<SpecHash>, BoxManagerError> {
        let mut out = HashSet::new();
        for info in self.list().await? {
            if info.status != boxes::BoxState::Active {
                continue;
            }
            // Deleted between the list and the lookup: gone, so needs nothing.
            let Some(session) = self.get_session(BoxKeyPredicate::Id(info.id)).await? else {
                continue;
            };
            let pkgs = session
                .needed_packages()
                .await
                .map_err(|e| BoxManagerError::other(format!("session {}: {e}", info.id)))?;
            out.extend(pkgs);
        }

        Ok(out)
    }

    /// Gets a handle to the session corresponding with the given predicate.
    pub async fn get_session(
        &self,
        pred: BoxKeyPredicate,
    ) -> Result<Option<BoxHandle>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::GetSession(pred, send))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// The handle of the session's live actor, if it has one. Never starts
    /// an actor. See [`ManagerMessage::GetRunning`].
    #[cfg(target_os = "linux")]
    pub(crate) async fn running_session(
        &self,
        id: SessionId,
    ) -> Result<Option<BoxHandle>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a send that fails drops the responder, and the recv below reports it"
        )]
        let _ = self.sender.send(ManagerMessage::GetRunning(id, send)).await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// Snapshots the terminal screen of a running session. `Ok(None)` when
    /// the session is unknown or has no live host — never starts an actor.
    pub async fn get_screen(
        &self,
        pred: BoxKeyPredicate,
    ) -> Result<Option<minimald_rpc::ScreenSnapshot>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::GetScreen(pred, send))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// Deletes the session with the given ID, cascadingly tearing down its
    /// running host and actor (if any) before removing its on-disk record.
    ///
    /// On success, returns one line per `on_destroy` hook that failed.
    /// Returns a `NotFound` error if no session with that ID is known.
    pub async fn delete_session(&self, id: SessionId) -> Result<Vec<String>, BoxManagerError> {
        self.delete(id, false).await.map(Option::unwrap_or_default)
    }

    /// [`Self::delete_session`] only for a session that has not finished activating. Returns
    /// `Ok(None)` and leaves the session alone when it had, as decided by the session after any
    /// finalize already in flight.
    pub async fn delete_session_if_unfinalized(
        &self,
        id: SessionId,
    ) -> Result<Option<Vec<String>>, BoxManagerError> {
        self.delete(id, true).await
    }

    async fn delete(
        &self,
        id: SessionId,
        only_if_unfinalized: bool,
    ) -> Result<Option<Vec<String>>, BoxManagerError> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::DeleteSession(id, only_if_unfinalized, send))
            .await;
        recv.await.expect("corresponding sessions manager is dead")
    }

    /// Shuts down all sessions for process termination. If force is true, live sessions are killed.
    /// If force is false but there are live sessions, an error is returned.
    pub async fn shutdown(&self, force: bool) -> Result<(), ()> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(ManagerMessage::Shutdown(force, send))
            .await;
        recv.await
            .expect("corresponding sessions manager is dead")
            .expect("no SessionError expected from shutdown msg")
    }

    /// Drop the `running` entry for a session whose actor terminated on its
    /// own (abort, failed verdict resume, create failure). Fire-and-forget:
    /// never awaits a reply, so a self-terminating actor can call it without
    /// any risk of a cycle with a manager that might be awaiting the actor.
    pub(crate) async fn evict(&self, id: SessionId) {
        let _ = self.sender.send(ManagerMessage::Evict(id)).await;
    }
}
