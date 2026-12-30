use super::*;

/// An error that occurred when attaching to a running session/its-shell.
#[derive(Debug)]
pub enum AttachError {
    SpawnFailed(std::io::Error),
    NoPty,
    ContextCreationFailed(String),
    /// The networking policy is incompatible with the network mode, e.g. an egress section on a
    /// non-`OwnIp` PTask.
    InvalidPolicy(boxes::PolicyError),
    /// Configuring the loadout of an unconfigured session during the attach failed.
    LoadoutFailed(std::io::Error),
    /// Recording the launch's egress-enforcement outcome on the box record failed. The box
    /// was killed and the attach failed, because a host-address box whose record says nothing
    /// about it must not run: reads would answer the host's state for a box that did launch.
    LaunchRecordUnwritable(std::io::Error),
    /// The session isn't attachable yet. Its composition awaits the client's verdict
    /// (`SubmitVerdict`), or the session is `Materializing` and the client still owes an
    /// attachments upload and `FinalizeSession`.
    BoxPending,
    /// The `WorkspaceFilesTarZst` upload is still streaming, so the Draft shortcut would
    /// scaffold a default against a half-empty tree. The client should retry once it lands.
    WorkspaceUploadInFlight,
    /// The session host is alive but its mailbox stayed full past the attach deadline.
    BoxBusy,
    /// The box carries host-handed addresses, the launch that bound its host-side row no longer
    /// holds the slot, and the VM host daemon holds no row for it. The host gate drops frames
    /// from an unregistered source, so any host handed out now would be rowless. Only the
    /// creator registers or resumes a row, so the refusal ends with its own exit status
    /// ([`minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS`]) and the client asks the VM host daemon
    /// for the row back and retries once. That status goes only on an interactive attach's
    /// channel. An exec's [`BoxActor::ensure_host`] refusal ends its channel with 1, and a
    /// forward's channel does not open.
    BoxHostRowEnded,
    /// The attach named a stopped or exited box and its resume was refused, leaving the box
    /// unchanged. The error's kind is the one a create of the same spec gives. The `u32` is the
    /// exit status the attach ends with: 2 for the terminal and the name refusals, 3 for a
    /// stored-spec refusal.
    ResumeRefused(std::io::Error, u32),
    /// The attach named a box whose spec sets `io.pty_enabled` to `false`:
    /// the box has no terminal for the client's to bind to. It
    /// carries the box's name, else its id, for the command that shows the
    /// box's output.
    NoTerminal(String),
}

impl AttachError {
    /// The exit status the client's attach ends with. The connection sends
    /// it before it closes the channel, for every refusal: without one, ssh
    /// exits 255, and the client reads that as a dropped connection and
    /// writes its blind terminal unwind over the refusal's text. A refused
    /// resume carries its own status, and so does a box whose host-side row
    /// ended. A box with no terminal ends with 2. Every other refusal ends
    /// with 1.
    pub fn exit_code(&self) -> u32 {
        const ATTACH_REFUSED: u32 = 1;
        match self {
            AttachError::ResumeRefused(_, code) => *code,
            AttachError::NoTerminal(_) => 2,
            AttachError::SpawnFailed(_)
            | AttachError::NoPty
            | AttachError::ContextCreationFailed(_)
            | AttachError::InvalidPolicy(_)
            | AttachError::LoadoutFailed(_)
            | AttachError::LaunchRecordUnwritable(_)
            | AttachError::BoxPending
            | AttachError::WorkspaceUploadInFlight
            | AttachError::BoxBusy => ATTACH_REFUSED,
            AttachError::BoxHostRowEnded => minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS,
        }
    }
}

impl std::error::Error for AttachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AttachError::InvalidPolicy(e) => Some(e),
            AttachError::LoadoutFailed(e) => Some(e),
            AttachError::LaunchRecordUnwritable(e) => Some(e),
            AttachError::ResumeRefused(e, _) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttachError::ContextCreationFailed(e) => {
                write!(f, "init of minimal context: {e}")
            }
            AttachError::NoPty => write!(f, "SSH channel did not configure a PTY"),
            AttachError::SpawnFailed(e) => write!(f, "session spawn: {e}"),
            AttachError::InvalidPolicy(e) => write!(f, "invalid session policy: {e}"),
            AttachError::LoadoutFailed(e) => write!(f, "configuring session loadout: {e}"),
            AttachError::LaunchRecordUnwritable(e) => write!(
                f,
                "starting the session failed: the session's saved state could \
                 not be updated: {e}"
            ),
            AttachError::BoxPending => write!(
                f,
                "session isn't attachable yet (still being activated; retry \
                 after the activation finishes)"
            ),
            AttachError::WorkspaceUploadInFlight => write!(
                f,
                "session is still receiving its workspace upload; retry the \
                 attach once the upload completes"
            ),
            AttachError::BoxBusy => {
                write!(f, "the session is busy; run the attach again in a moment")
            }
            AttachError::BoxHostRowEnded => {
                write!(
                    f,
                    "the VM host released this box's network addresses. Run the same command \
                     again to ask for them back"
                )
            }
            AttachError::ResumeRefused(e, _) => write!(f, "{e}"),
            AttachError::NoTerminal(address) => write!(
                f,
                "it runs without a terminal. Run `min box logs {address}` to see its output."
            ),
        }
    }
}

impl BoxActor {
    pub(super) async fn attach(
        &mut self,
        box_hnd: BoxHandle,
        conn_username: String,
        channel: Channel<Msg>,
        config: ChannelConfig,
        attacher: Option<std::sync::Weak<()>>,
    ) -> Result<(), AttachError> {
        let sz = WinSize::from(match config.pty.as_ref() {
            Some(pty) => pty,
            None => return Err(AttachError::NoPty),
        });

        // The client's session keys are re-validated as a backstop, so a bad chord falls back to
        // the default. They are per channel, so two clients with different configs on one session
        // each get their own chord.
        let session_keys = SessionKeys::from_env(&config.env_vars).validated_or_default();

        // `SSH_TTY` and `SSH_CONNECTION`/`SSH_CLIENT` are omitted from the attach environment:
        // the sandbox has no host `/dev/pts` and the transport is a local Unix socket, so any
        // value would name something that does not exist in-session.
        let attach_env = {
            let inherited = inherited_box_env(&config.env_vars);
            let mut connection = Vec::new();
            match config.pty.as_ref().map(|pty| pty.term.as_str()) {
                Some(term) if !term.is_empty() => {
                    tracing::info!(term, "attach carries a terminal");
                    connection.push(("TERM".to_string(), term.to_string()));
                }
                // OpenSSH sends an empty pty-req term string when its own `TERM` is unset. The
                // box keeps the last published `TERM`, which is logged because it looks the
                // same as nothing having changed.
                _ => tracing::info!(
                    "attach carries no terminal (client sent an empty pty-req term); \
                     keeping the last published TERM"
                ),
            }
            // The detach hint is built daemon-side from the negotiated keys, never forwarded from
            // the client. The MOTD template interpolates it with `${VAR:-fallback}` so an unset
            // var still renders.
            connection.push((
                "MINIMAL_DETACH_HINT".to_string(),
                format!(
                    "{} then {}",
                    session_keys.leader.as_config_str(),
                    session_keys.detach_key.as_config_str(),
                ),
            ));
            box_runtime::AttachEnv {
                inherited,
                connection,
                entrypoint: Vec::new(),
            }
        };

        // A session that was never configured is set up here with an empty contribution. A
        // composition that comes back `Pending` needs a client-side gate and falls through to
        // the refusal below.
        //
        // The shortcut works only when the composition has no attachments. Attachments need the
        // client's `WorkspaceAttachmentsTarZst` upload and `FinalizeSession`, which this path cannot
        // solicit, so the record would stay `Materializing` and every later attach would hit
        // `BoxPending`.
        if let BoxInner::Draft { pending: None } = &self.inner {
            // Mid-upload the tree is half populated, and a scaffolded default would conflict with
            // the layout the upload lands.
            if self.workspace_uploads_in_flight > 0 {
                return Err(AttachError::WorkspaceUploadInFlight);
            }
            // While the creating connection is live and is not the one attaching, it is
            // mid-activation. Configuring from elsewhere would compose an empty contribution
            // against a workspace it has not finished with, then refuse the creator's own
            // configure.
            if self.creator.as_ref().is_some_and(|creator| {
                creator.strong_count() > 0
                    && !attacher
                        .as_ref()
                        .is_some_and(|attacher| std::sync::Weak::ptr_eq(attacher, creator))
            }) {
                return Err(AttachError::BoxPending);
            }
            // Hooks are forced off regardless of the record. A project hook needs a client-side
            // policy decision this path cannot obtain, so composing with hooks on would return
            // `Pending` and fail every attach to a hook-declaring project.
            self.configure_loadout(WireContribution::default(), false)
                .await
                .map_err(AttachError::LoadoutFailed)?;
            let has_attachments = matches!(
                &self.inner,
                BoxInner::Active {
                    composition: Some(c),
                    ..
                } if !c.attachments().is_empty()
            );
            if has_attachments {
                return Err(AttachError::LoadoutFailed(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "this session's configuration includes attachments that only \
                     `min session start` can apply; remove it with \
                     `min box rm --force <box>`, then run \
                     `min session start` again",
                )));
            }
            // `finalize` checks the attachment marker only when the composition has attachments, so an
            // empty composition needs no dir or marker.
            self.finalize().await.map_err(AttachError::LoadoutFailed)?;
        }

        // An attach to a stopped or exited box resumes it first. The resume sets the record to
        // `running` so the gate below passes. A launch that fails restores the state it resumed
        // from.
        let resumed = self.resume(StartOp::Resume).await?;
        let launched = self
            .attach_launch(
                box_hnd,
                conn_username,
                channel,
                sz,
                attach_env,
                session_keys,
            )
            .await;
        if let Some(pending) = resumed {
            self.finish_resume(pending, &launched).await;
        }
        launched
    }

    /// The launch half of [`Self::attach`]: past the loadout and the resume,
    /// it hands the channel to the box's host, minting one when none runs.
    async fn attach_launch(
        &mut self,
        box_hnd: BoxHandle,
        conn_username: String,
        channel: Channel<Msg>,
        sz: WinSize,
        attach_env: box_runtime::AttachEnv,
        session_keys: SessionKeys,
    ) -> Result<(), AttachError> {
        // A Materializing session's attachments may not be on disk yet, and materializing without
        // them would produce a broken sandbox rootfs.
        let record = self
            .record
            .record()
            .await
            .map_err(AttachError::LoadoutFailed)?;
        if record.status != BoxState::Active {
            return Err(AttachError::BoxPending);
        }
        // An attach binds the client's terminal to the box's, so the box's
        // spec must set `io.pty_enabled`. A box filed with no spec starts its
        // login shell on a terminal. A spec that cannot be read is refused by
        // the launch below, in its own words.
        if let Ok(Some(spec)) = self.held_spec().await
            && !spec.pty_enabled
        {
            tracing::info!(
                box_id = %self.record.id(),
                "refused the attach: the box spec sets no terminal"
            );
            let address = record
                .name
                .clone()
                .unwrap_or_else(|| self.record.id().to_string());
            return Err(AttachError::NoTerminal(address));
        }
        // Checked before any respawn or re-mint: a registered box whose row is gone must not get
        // a rowless host, however the slot came to lack its binding launch (the shell exited, a
        // hook run relaunched over a dead host, or the daemon restarted).
        if self.host_row_lost(&record).await {
            return Err(AttachError::BoxHostRowEnded);
        }
        let holds_host_row = record.box_addresses.is_some();

        // A host minted to run hooks has an environment with no terminal, and the shell's
        // `environ` cannot be revised in place. Nothing of the user's runs in it yet (its shell
        // is held at the launch's start gate), so it is replaced with one minted for the
        // attaching terminal. An `Exec`-minted host is not replaced because a command is live
        // in it. A box the host registered is not replaced because ending its PTask ends the
        // shuttle connection the host-side row is tied to. Both ride on the per-attach
        // environment the host republishes. A kept hook host's shell starts when this attach
        // releases its start gate, after the activate hooks.
        let declares_terminal = attach_env.declares_terminal();
        // A box that runs a command on its terminal never keeps the hook-launched shell, because
        // the kept shell would start where the command belongs. It is replaced as `ensure_host`
        // replaces it: a host-side row is rejoined while the VM host daemon says it stands, and
        // the attach is refused otherwise so the box is never left rowless.
        let command_behind_hooks = self.host_origin == HostOrigin::Hooks
            && matches!(&self.inner, BoxInner::Active { host: Some(_), .. })
            && self.starts_command_on_terminal().await;
        let rejoins_row =
            command_behind_hooks && holds_host_row && self.host_row_stands(&record).await;
        if command_behind_hooks && holds_host_row && !rejoins_row {
            tracing::warn!(
                box_id = %self.record.id(),
                "refused the attach: the VM host daemon did not confirm the box's host-side \
                 row stands, so replacing the hook-launched shell with the box's command \
                 would leave the box rowless"
            );
            return Err(AttachError::SpawnFailed(std::io::Error::other(
                CommandBehindHookShell,
            )));
        }
        let respawn_for_terminal = command_behind_hooks
            || replaces_host_for_terminal(self.host_origin, declares_terminal, holds_host_row);
        // Kept only for its row: the same host would be replaced without one.
        let kept_for_host_row = !respawn_for_terminal
            && replaces_host_for_terminal(self.host_origin, declares_terminal, false);
        if respawn_for_terminal
            && let BoxInner::Active {
                host: slot @ Some(_),
                ..
            } = &mut self.inner
        {
            if command_behind_hooks {
                tracing::info!(
                    rejoins_row,
                    "replacing the hook-launched session shell with the box's command"
                );
            } else {
                tracing::info!(
                    "replacing the hook-launched session shell with one minted for the attaching terminal"
                );
            }
            let (handle, mut join) = slot.take().expect("matched on Some");
            // Bounded, so a wedged loop is aborted instead of parking the attach. Same as shutdown.
            Self::kill_and_stop_loop(&handle, &mut join, false).await;
            if command_behind_hooks {
                // As `ensure_host` does after its kill: the slot no longer holds the binding
                // launch's host, so the launch below rejoins the row and reads it again once up.
                self.slot_holds_row = false;
                self.relaunch_row_confirmed = rejoins_row;
            }
        } else if kept_for_host_row {
            tracing::info!(
                "kept the hook-launched session shell: replacing it would end the box's \
                 host-side row; the terminal's environment rides the per-attach republish"
            );
        }

        let host = match &mut self.inner {
            // A client is mid create flow, and composing here would discard the items it is
            // still gating.
            BoxInner::Draft { .. } => return Err(AttachError::BoxPending),
            BoxInner::Active { host, .. } => host,
        };
        match host {
            None => {
                self.mint_box_host(
                    box_hnd,
                    conn_username,
                    channel,
                    sz,
                    attach_env,
                    session_keys,
                )
                .await
            }
            Some((h, _)) => {
                // `TERM` describes the terminal on the other end of this channel, so every attach
                // carries the connection facts.
                match h
                    .attach(channel, sz, attach_env.connection_env(), session_keys)
                    .await
                {
                    // A command on the terminal whose minting attach timed out before its binding
                    // was in place is still held at its gate, and this attach's binding opens it.
                    Ok(()) => {
                        let h = h.clone();
                        self.release_held_program(&h).await;
                        Ok(())
                    }
                    Err(box_runtime::HostAttachError::Closed(channel, sz)) => {
                        // The loop can end between the check at the top and this send, and
                        // re-minting would re-attach a registered box rowless.
                        if self.host_row_lost(&record).await {
                            return Err(AttachError::BoxHostRowEnded);
                        }
                        self.mint_box_host(
                            box_hnd,
                            conn_username,
                            channel,
                            sz,
                            attach_env,
                            session_keys,
                        )
                        .await
                    }
                    Err(box_runtime::HostAttachError::Timeout) => {
                        // The host is alive but its mailbox stayed full past
                        // the attach deadline. Re-minting here would abort a
                        // busy-but-healthy shell, orphaning its processes and
                        // skipping its NetGuard teardown. Refuse instead: the
                        // client can retry once the host drains.
                        Err(AttachError::BoxBusy)
                    }
                }
            }
        }
    }
}
