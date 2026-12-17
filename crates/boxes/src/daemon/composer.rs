//! Daemon-side composer: joins the client's wire contribution with the project and package
//! contributions into a [`Composition`], or into a pending response the client must gate.

use std::collections::BTreeMap;

use crate::SessionId;
use crate::core::compose::{
    Composable, ComposeError, ComposeOptions, Composition, Contribution, Error, SessionAttachment,
    SessionVar, StoredEnv, contribution_to_pending, deferring_env,
};
use crate::core::primitives::ResolvedAttachment;
use crate::core::source::{
    Provenanced, ProvenancedAttachment, ProvenancedHook, ProvenancedPackage, ProvenancedVar, Source,
};
use crate::wire::policy::{WireAttachmentVerdict, WireVarVerdict};
use crate::wire::primitives::PendingId;
use crate::wire::request::{
    ContributionResponse, ContributionVerdict, WireBoxEntry, WireContribution,
};

/// Daemon-side state retained across a `Pending` outcome. [`resume_from_verdict`] uses it to
/// reattach provenance the wire schema doesn't carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingComposeState {
    /// Daemon-collected packages (no per-item wire verdict).
    pub daemon_packages: Vec<ProvenancedPackage>,
    /// Daemon-collected vars keyed by the [`PendingId`] shipped on
    /// the wire response. Supplies source provenance the verdict
    /// omits.
    pub pending_vars: BTreeMap<PendingId, ProvenancedVar>,
    /// Daemon-collected attachments keyed by [`PendingId`]. Supplies
    /// destination and source provenance the verdict omits.
    pub pending_attachments: BTreeMap<PendingId, ProvenancedAttachment>,
    /// Daemon-collected lifecycle hooks keyed by [`PendingId`]. The hook stays here, so an
    /// approval carries back only a decision and the client cannot substitute a different script.
    pub pending_hooks: BTreeMap<PendingId, ProvenancedHook>,
    /// Client's already-gated wire contribution, untouched.
    pub client_contribution: WireContribution,
}

/// Output of [`SessionComposer::compose`]. `Ready` when the daemon collected no items needing a
/// per-item user gate (vars, attachments, hooks); `Pending` when the client must supply a verdict
/// before the composition can finalize via [`resume_from_verdict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposeOutcome {
    /// All items decided; the assembled composition is ready.
    Ready(Composition),
    /// The client must gate the items in `response` before composition completes; hand `state`
    /// back to [`resume_from_verdict`] once the verdict returns.
    Pending {
        response: ContributionResponse,
        state: PendingComposeState,
    },
}

/// Accumulator for daemon-side contributions (project + packages),
/// joined with the client's already-gated wire contribution to
/// produce a [`ComposeOutcome`].
pub struct SessionComposer {
    client: WireContribution,
    contribution: Contribution,
    env: StoredEnv,
}

impl core::fmt::Debug for SessionComposer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionComposer")
            .field("client", &self.client)
            .field("contribution", &self.contribution)
            .field("env", &"<closure>")
            .finish()
    }
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SessionComposer>();
};

impl SessionComposer {
    /// Construct a composer seeded with the client's wire
    /// contribution and the daemon-side [`deferring_env`] lookup —
    /// inherited vars are never resolved against the daemon's own
    /// environment; the client resolves them against the user's env.
    #[must_use]
    pub fn new(client: WireContribution) -> Self {
        Self {
            client,
            contribution: Contribution::new(),
            env: deferring_env(),
        }
    }

    /// Replace the env lookup.
    #[must_use]
    pub fn with_env(mut self, env: StoredEnv) -> Self {
        self.env = env;
        self
    }

    /// Add a daemon-side [`Composable`] (typically project- or
    /// package-level) to this composer's accumulator. The wire
    /// contribution passed at construction is kept separate and
    /// joined back in during [`Self::compose`].
    ///
    /// # Errors
    ///
    /// Returns any error the contributor surfaces from [`Composable::contribute`].
    pub fn add(&mut self, c: impl Composable) -> Result<(), Error> {
        let incoming = c.contribute(&*self.env)?;
        // `merge` is atomic: on `Err`, `self.contribution` is untouched.
        self.contribution.merge(incoming)?;
        Ok(())
    }

    /// Add a sequence of contributors.
    ///
    /// # Errors
    ///
    /// Returns the first error from any contributor.
    pub fn add_all<C, I>(&mut self, items: I) -> Result<(), Error>
    where
        C: Composable,
        I: IntoIterator<Item = C>,
    {
        for c in items {
            self.add(c)?;
        }
        Ok(())
    }

    /// Produce a finalized [`Composition`], or a
    /// [`ContributionResponse`] the client must gate before
    /// resuming via `SubmitVerdict`.
    ///
    /// The daemon never runs user policy. Any daemon-collected var, attachment or lifecycle hook is
    /// routed back to the client as a pending item. A daemon contribution carrying only packages,
    /// which have no per-item gate, is installed as-is and merged with the client's already-gated
    /// wire contribution.
    ///
    /// `session_id` correlates a future `SubmitVerdict` back to
    /// this compose call.
    ///
    /// # Errors
    ///
    /// See [`ComposeError`].
    pub fn compose(
        self,
        session_id: SessionId,
        _options: ComposeOptions,
    ) -> Result<ComposeOutcome, ComposeError> {
        let Self {
            mut client,
            mut contribution,
            env,
        } = self;
        // Packages may not supply attachments, nor vars that carry user data (env-inherited values).
        // Strip them before gating so they never reach the client or the Composition. An item a
        // package shares with a project or loadout still composes in via that source's entry.
        contribution.drop_package_supplied_attachments_and_user_data_vars();
        // The entry's items join the daemon's before the gate, so they face the same verdicts.
        if let Some(entry) = client.entry.take() {
            compose_entry(&mut contribution, *entry, &*env)?;
        }
        let Contribution {
            vars,
            attachments,
            packages,
            lifecycle_hooks,
        } = contribution;

        // All-decided fast path: packages are the only domain with no per-item verdict, so a
        // daemon contribution carrying nothing else assembles directly into the Composition.
        // Lifecycle hooks count against it, or a project whose only contribution was hooks would
        // skip the gate.
        tracing::info!(
            daemon_vars = vars.len(),
            daemon_attachments = attachments.len(),
            daemon_packages = packages.len(),
            daemon_hooks = lifecycle_hooks.len(),
            "compose: daemon-side contribution collected",
        );
        if vars.is_empty() && attachments.is_empty() && lifecycle_hooks.is_empty() {
            let mut composition = Composition::from_daemon_passthrough(packages, Vec::new());
            composition.extend_from_wire(client)?;
            return Ok(ComposeOutcome::Ready(composition));
        }

        // Packages aren't on the wire, they only live on the stash. Every gated domain is
        // stashed by `PendingId` so `resume_from_verdict` can reattach provenance.
        let transform = contribution_to_pending(vars, attachments, lifecycle_hooks);
        let response = ContributionResponse {
            session_id,
            vars: transform.wire.vars,
            attachments: transform.wire.attachments,
            lifecycle_hooks: transform.wire.lifecycle_hooks,
        };
        Ok(ComposeOutcome::Pending {
            response,
            state: PendingComposeState {
                daemon_packages: packages,
                pending_vars: transform.pending_vars,
                pending_attachments: transform.pending_attachments,
                pending_hooks: transform.pending_hooks,
                client_contribution: client,
            },
        })
    }
}

/// Composes the expanded entry the client sent into the daemon's
/// `contribution`, every item tagged as the project's.
///
/// A list the entry leaves out (`None`) leaves the daemon's own list of
/// that kind as it is. A list it carries is applied as follows:
///
/// - `attachments` and `lifecycle_hooks` replace the project's own items of
///   that kind, so a present empty list leaves the project none.
/// - `env_vars`, the entry's one variable table, sets each variable it
///   names, in place of the project's value for it. The daemon folds the project's stack
///   variables into its project list, so the project's other variables
///   stay.
/// - `packages` adds each package that the daemon does not have yet. The
///   daemon's project list also holds the stack's packages, so none is
///   removed.
///
/// Items from a package or a loadout are never touched.
fn compose_entry(
    contribution: &mut Contribution,
    entry: WireBoxEntry,
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(), ComposeError> {
    let WireBoxEntry {
        name,
        box_type,
        project,
        packages,
        env_vars,
        attachments,
        lifecycle_hooks,
    } = entry;
    tracing::info!(
        entry = %name,
        box_type = %box_type,
        packages = ?packages.as_ref().map(Vec::len),
        env_vars = ?env_vars.as_ref().map(std::collections::BTreeMap::len),
        attachments = ?attachments.as_ref().map(crate::core::primitives::Attachments::len),
        lifecycle_hooks = ?lifecycle_hooks.as_ref().map(Vec::len),
        "compose: composing the project from the received entry (absent lists keep the project's own)",
    );
    let source = Source::Project { path: project };
    let is_project = |s: &Source| matches!(s, Source::Project { .. });
    let incoming = crate::core::compose::contribute_primitives(
        &source,
        packages.clone().unwrap_or_default(),
        env_vars.clone().unwrap_or_default(),
        Vec::new(),
        attachments.clone().unwrap_or_default(),
        lifecycle_hooks.clone().unwrap_or_default(),
        env,
    )
    .map_err(|e| ComposeError::InvalidWireItem {
        what: "expanded entry",
        context: format!("entry `{name}`: {e}"),
    })?;
    let Contribution {
        vars: incoming_vars,
        attachments: incoming_attachments,
        packages: incoming_packages,
        lifecycle_hooks: incoming_hooks,
    } = incoming;

    if attachments.is_some() {
        contribution.attachments.retain(|p| !is_project(p.source()));
        contribution.attachments.extend(incoming_attachments);
    }
    if lifecycle_hooks.is_some() {
        contribution
            .lifecycle_hooks
            .retain(|h| !is_project(h.source()));
        contribution.lifecycle_hooks.extend(incoming_hooks);
    }
    if env_vars.is_some() {
        let names: std::collections::BTreeSet<String> = incoming_vars
            .iter()
            .map(|v| v.var().name().to_owned())
            .collect();
        contribution
            .vars
            .retain(|v| !(is_project(v.source()) && names.contains(v.var().name())));
        contribution.vars.extend(incoming_vars);
    }
    if packages.is_some() {
        for package in incoming_packages {
            let held = contribution
                .packages
                .iter()
                .any(|p| is_project(p.source()) && p.package() == package.package());
            if !held {
                contribution.packages.push(package);
            }
        }
    }
    Ok(())
}

/// Assemble a finalized [`Composition`] from the daemon's stashed
/// [`PendingComposeState`] and the client's [`ContributionVerdict`].
/// Pure: no env, no policy — every value and decision arrives on
/// the verdict.
///
/// `Approved` items are included and `Ignored` items are dropped. A single `Denied` aborts the
/// whole resume with [`ComposeError::Denied`], because a rejected item cannot be silently
/// dropped: the session would differ from what its sources declared.
///
/// # Errors
///
/// - [`ComposeError::InvalidWireItem`] if the verdict references a
///   [`PendingId`] absent from the stash, or omits one that was
///   pending.
/// - [`ComposeError::Denied`] if any entry is `Denied`.
/// - [`ComposeError::Conflict`] / [`ComposeError::InvalidWireItem`]
///   from merging the client's wire contribution.
pub fn resume_from_verdict(
    state: PendingComposeState,
    verdict: ContributionVerdict,
) -> Result<Composition, ComposeError> {
    let PendingComposeState {
        daemon_packages,
        pending_vars,
        pending_attachments,
        pending_hooks,
        client_contribution,
    } = state;

    let accepted_hooks = apply_hook_verdicts(pending_hooks, verdict.lifecycle_hooks)?;
    let mut composition = Composition::from_daemon_passthrough(daemon_packages, accepted_hooks);

    let accepted_vars = apply_var_verdicts(pending_vars, verdict.vars)?;
    let accepted_attachments =
        apply_attachment_verdicts(&pending_attachments, verdict.attachments)?;
    composition.extend_with(accepted_vars, accepted_attachments)?;
    composition.extend_from_wire(client_contribution)?;
    Ok(composition)
}

/// Walk the hook verdict, keeping the hooks the client approved.
///
/// A hook the verdict never mentions is dropped, not kept: silence from the client must fail
/// closed.
///
/// A `Denied` verdict aborts the whole resume, as it does for vars and attachments.
///
/// # Errors
///
/// - [`ComposeError::InvalidWireItem`] if a verdict names a
///   [`PendingId`] that isn't in the stash.
/// - [`ComposeError::Denied`] if any hook was refused.
fn apply_hook_verdicts(
    mut pending_hooks: BTreeMap<PendingId, ProvenancedHook>,
    hook_verdicts: Vec<crate::wire::policy::WireHookVerdict>,
) -> Result<Vec<ProvenancedHook>, ComposeError> {
    use crate::wire::policy::WireHookVerdict as V;

    let mut accepted = Vec::new();
    for v in hook_verdicts {
        let (id, approved) = match v {
            V::Approved { id } => (id, true),
            V::Denied { id } => {
                let from = pending_hooks.get(&id).map(|h| h.source().clone());
                return Err(match from {
                    Some(from) => ComposeError::Denied {
                        what: "lifecycle hook".to_string(),
                        from,
                    },
                    None => ComposeError::InvalidWireItem {
                        what: "hook verdict for an unknown pending id",
                        context: format!("id {}", id.get()),
                    },
                });
            }
            V::Ignored { id } => (id, false),
        };
        let hook = pending_hooks
            .remove(&id)
            .ok_or_else(|| ComposeError::InvalidWireItem {
                what: "hook verdict for an unknown pending id",
                context: format!("id {}", id.get()),
            })?;
        if approved {
            accepted.push(hook);
        }
    }
    // Log rather than fail: a client that sends no hook verdicts must still activate, and the
    // hooks are already dropped.
    if !pending_hooks.is_empty() {
        tracing::info!(
            dropped = pending_hooks.len(),
            "compose: lifecycle hooks with no client verdict were dropped",
        );
    }
    Ok(accepted)
}

/// Walk the var verdict, draining `pending_vars` as items are
/// addressed. Returns the [`SessionVar`]s that survived (Approved
/// items reattached to their stashed source) or surfaces a structured
/// error for: missing/unknown `PendingId`s, omitted stash entries,
/// or a `Denied` verdict (which terminates the resume).
fn apply_var_verdicts(
    mut pending_vars: BTreeMap<PendingId, ProvenancedVar>,
    var_verdicts: Vec<WireVarVerdict>,
) -> Result<Vec<SessionVar>, ComposeError> {
    // Snapshot every stashed var's source before walking the verdict. The walk drains
    // `pending_vars`, so a duplicate-id verdict would otherwise find the stash drained and have
    // no source for the `Denied` provenance.
    let pending_var_sources: BTreeMap<PendingId, Source> = pending_vars
        .iter()
        .map(|(id, pv)| (*id, pv.source().clone()))
        .collect();

    let mut accepted: Vec<SessionVar> = Vec::new();
    // Unlike attachments, each id maps 1:1 to a pending var, so a verdict with two entries for the
    // same id is a broken client. The `seen` set reports it as `duplicate` rather than as the
    // `unknown` fallout of the first entry having drained the stash.
    let mut seen: std::collections::BTreeSet<PendingId> = std::collections::BTreeSet::new();
    for v in var_verdicts {
        let id_for_dedupe = match &v {
            WireVarVerdict::Approved { id, .. }
            | WireVarVerdict::Ignored { id, .. }
            | WireVarVerdict::Denied { id, .. } => *id,
        };
        if !seen.insert(id_for_dedupe) {
            return Err(ComposeError::InvalidWireItem {
                what: "verdict contains duplicate var entry",
                context: format!("pending id {id_for_dedupe:?}"),
            });
        }
        match v {
            WireVarVerdict::Approved { id, value } => {
                let pv = take_pending(&mut pending_vars, id, "var")?;
                // The verdict's `value` is the client-resolved value, possibly edited at the
                // prompt. The stashed `pv` supplies the source the wire schema doesn't echo.
                let (_, source) = pv.into_parts();
                accepted.push(SessionVar::new(value.into(), source));
            }
            WireVarVerdict::Ignored { id, name: _ } => {
                take_pending(&mut pending_vars, id, "var")?;
            }
            WireVarVerdict::Denied { id, name } => {
                let from =
                    pending_var_sources
                        .get(&id)
                        .cloned()
                        .ok_or(ComposeError::InvalidWireItem {
                            what: "verdict references unknown pending var id",
                            context: format!("denied var id {id:?} (`{name}`)"),
                        })?;
                return Err(ComposeError::Denied { what: name, from });
            }
        }
    }
    if let Some((id, pv)) = pending_vars.into_iter().next() {
        return Err(ComposeError::InvalidWireItem {
            what: "verdict missing entry for pending var",
            context: format!("pending id {id:?} (`{}`)", pv.var().name()),
        });
    }
    Ok(accepted)
}

/// Walk the attachment verdict against the stash without consuming
/// entries — a single stashed `PendingId` backs many verdicts (one
/// per glob match). Returns the [`SessionAttachment`]es that survived or
/// surfaces a structured error for: duplicate `(id, host_path)`
/// entries, missing/unknown `PendingId`s, stash entries the verdict
/// never mentioned, or a `Denied` verdict.
fn apply_attachment_verdicts(
    pending_attachments: &BTreeMap<PendingId, ProvenancedAttachment>,
    attachment_verdicts: Vec<WireAttachmentVerdict>,
) -> Result<Vec<SessionAttachment>, ComposeError> {
    let mut accepted: Vec<SessionAttachment> = Vec::new();
    let mut touched_ids: std::collections::BTreeSet<PendingId> = std::collections::BTreeSet::new();
    // Verdicts are deduped by `(PendingId, host_path)`, so two decisions for the same matched
    // file are an error instead of one silently landing in the composition.
    let mut seen_entries: std::collections::BTreeSet<(PendingId, paths::HostAbsPath)> =
        std::collections::BTreeSet::new();
    for p in attachment_verdicts {
        let (id, host_path_for_dedupe) = match &p {
            WireAttachmentVerdict::Approved { id, host_path, .. }
            | WireAttachmentVerdict::Ignored { id, host_path }
            | WireAttachmentVerdict::Denied { id, host_path } => (*id, host_path.clone()),
        };
        if !seen_entries.insert((id, host_path_for_dedupe.clone())) {
            return Err(ComposeError::InvalidWireItem {
                what: "verdict contains duplicate attachment entry",
                context: format!(
                    "pending id {id:?}, host_path `{}`",
                    host_path_for_dedupe.as_str(),
                ),
            });
        }

        match p {
            WireAttachmentVerdict::Approved {
                id,
                host_path,
                destination,
            } => {
                let pp = lookup_attachment(pending_attachments, id)?;
                touched_ids.insert(id);
                // Use the client-computed `destination`, not `pp.attachment().dest()`. The pending's
                // dest is the base (e.g. `~/.claude` for a `~/.claude/**` mapping), which would
                // collapse every file's dest to that base and trip the attachment-destination
                // conflict check on the second file.
                //
                // A `..` traversal cannot arrive here: `destination` deserializes through
                // `SandboxRelPath::try_new`, which rejects absolute paths and any `..` component.
                let source = pp.source().clone();
                accepted.push(SessionAttachment::new(
                    ResolvedAttachment::new(host_path, destination),
                    source,
                ));
            }
            WireAttachmentVerdict::Ignored { id, host_path: _ } => {
                lookup_attachment(pending_attachments, id)?;
                touched_ids.insert(id);
            }
            WireAttachmentVerdict::Denied { id, host_path } => {
                let pp = lookup_attachment(pending_attachments, id)?;
                let from = pp.source().clone();
                return Err(ComposeError::Denied {
                    what: host_path.as_str().to_string(),
                    from,
                });
            }
        }
    }
    // Every stashed pending attachment must be mentioned by the verdict. A glob that matched no file
    // still gets an `Ignored { id, host_path: <glob> }` entry, so a miss is a malformed verdict.
    if let Some((id, pp)) = pending_attachments
        .iter()
        .find(|(id, _)| !touched_ids.contains(id))
    {
        return Err(ComposeError::InvalidWireItem {
            what: "verdict missing entry for pending attachment",
            context: format!(
                "pending id {id:?} (source pattern `{}`)",
                pp.attachment().source(),
            ),
        });
    }
    Ok(accepted)
}

/// Pop a stashed pending item by id, returning a structured error if
/// the verdict referenced an id that isn't on the stash. Shared by
/// the var branches of [`resume_from_verdict`].
fn take_pending<T>(
    map: &mut BTreeMap<PendingId, T>,
    id: PendingId,
    domain: &'static str,
) -> Result<T, ComposeError> {
    map.remove(&id).ok_or(ComposeError::InvalidWireItem {
        what: "verdict references unknown pending id",
        context: format!("{domain} id {id:?}"),
    })
}

/// Look up a stashed pending attachment by id without consuming the entry —
/// a single stashed [`ProvenancedAttachment`] backs many wire verdicts (one
/// per expanded glob match), so the stash entry must outlive any single
/// lookup. Returns a structured error if the id isn't on the stash.
fn lookup_attachment(
    map: &BTreeMap<PendingId, ProvenancedAttachment>,
    id: PendingId,
) -> Result<&ProvenancedAttachment, ComposeError> {
    map.get(&id).ok_or(ComposeError::InvalidWireItem {
        what: "verdict references unknown pending attachment id",
        context: format!("pending id {id:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::source::{Provenanced, Source};
    use crate::wire::primitives::{WireResolvedVar, WireSessionVar, WireSource};

    fn user_loadout() -> Source {
        Source::UserLoadout { name: "dev".into() }
    }

    fn nil_id() -> SessionId {
        SessionId::nil()
    }

    fn unwrap_ready(outcome: ComposeOutcome) -> Composition {
        match outcome {
            ComposeOutcome::Ready(c) => c,
            ComposeOutcome::Pending { .. } => panic!("expected Ready, got Pending"),
        }
    }

    #[test]
    fn empty_inputs_produce_empty_composition() {
        let composer = SessionComposer::new(WireContribution::default());
        let res = unwrap_ready(
            composer
                .compose(nil_id(), ComposeOptions::default())
                .unwrap(),
        );
        assert!(
            res.vars().is_empty(),
            "expected empty, got {:?}",
            res.vars()
        );
        assert!(
            res.attachments().is_empty(),
            "expected empty, got {:?}",
            res.attachments()
        );
        assert!(
            res.packages().is_empty(),
            "expected empty, got {:?}",
            res.packages()
        );
        assert!(
            res.lifecycle_hooks().is_empty(),
            "expected empty, got {:?}",
            res.lifecycle_hooks()
        );
    }

    #[test]
    fn daemon_collected_var_routes_to_pending() {
        use crate::core::compose::{Composable, Contribution, Error};
        use crate::core::primitives::{LenientVarEntry, LenientVarName, ResolvedVar, VarValue};
        use crate::core::source::ProvenancedVar;
        use crate::wire::primitives::WireVarSpec;

        struct ProjectVar;
        impl Composable for ProjectVar {
            fn contribute(
                self,
                _env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
            ) -> Result<Contribution, Error> {
                let entry = LenientVarEntry::new(
                    LenientVarName::try_new("PROJECT_VAR")?,
                    VarValue::specified("from-project"),
                );
                let (name, value) = entry.into_parts();
                let resolved = ResolvedVar::resolve_with(name.into_inner(), value, |_| {
                    Err(std::env::VarError::NotPresent)
                })?;
                let mut c = Contribution::new();
                c.push_var(ProvenancedVar::new(
                    resolved,
                    Source::Project {
                        path: paths::HostPath::try_new("/proj").unwrap(),
                    },
                ));
                Ok(c)
            }
        }

        let mut composer = SessionComposer::new(WireContribution::default());
        composer.add(ProjectVar).unwrap();

        let id = SessionId::parse_str("00000000-0000-0000-0000-000000000007").unwrap();
        let outcome = composer.compose(id, ComposeOptions::default()).unwrap();
        match outcome {
            ComposeOutcome::Pending { response, state } => {
                assert_eq!(response.session_id, id);
                assert_eq!(response.vars.len(), 1);
                let v = &response.vars[0];
                assert_eq!(v.name, "PROJECT_VAR");
                assert!(
                    matches!(&v.spec, WireVarSpec::Specified { value } if value == "from-project")
                );
                assert!(
                    response.attachments.is_empty(),
                    "expected empty, got {:?}",
                    response.attachments
                );
                assert!(
                    response.lifecycle_hooks.is_empty(),
                    "expected empty, got {:?}",
                    response.lifecycle_hooks
                );
                assert!(
                    state.daemon_packages.is_empty(),
                    "expected empty, got {:?}",
                    state.daemon_packages
                );
                assert!(state.pending_hooks.is_empty());
                assert_eq!(state.client_contribution, WireContribution::default());
            }
            ComposeOutcome::Ready(_) => panic!("expected Pending, got Ready"),
        }
    }

    #[test]
    fn daemon_collected_hooks_route_to_pending_not_ready() {
        use crate::core::compose::{Composable, Contribution, Error};
        use crate::core::lifecyclehook::{HookScript, LifecycleHook};
        use crate::core::source::ProvenancedHook;

        struct ProjectPkgAndHook;
        impl Composable for ProjectPkgAndHook {
            fn contribute(
                self,
                _env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
            ) -> Result<Contribution, Error> {
                let src = Source::Project {
                    path: paths::HostPath::try_new("/proj").unwrap(),
                };
                let hook = LifecycleHook::builder()
                    .with_on_activate(HookScript::inline("echo go"))
                    .build()
                    .expect("hook has at least one callback");
                let mut c = Contribution::new();
                c.push_package(ProvenancedPackage::new("ripgrep", src.clone()));
                c.push_hook(ProvenancedHook::new(hook, src));
                Ok(c)
            }
        }

        let mut composer = SessionComposer::new(WireContribution::default());
        composer.add(ProjectPkgAndHook).unwrap();

        match composer
            .compose(nil_id(), ComposeOptions::default())
            .unwrap()
        {
            ComposeOutcome::Pending { response, state } => {
                assert_eq!(response.vars.len(), 0);
                assert_eq!(response.attachments.len(), 0);
                assert_eq!(response.lifecycle_hooks.len(), 1);
                let id = response.lifecycle_hooks[0].id;
                assert!(state.pending_hooks.contains_key(&id));
                assert_eq!(state.daemon_packages.len(), 1);
                assert_eq!(state.daemon_packages[0].package(), "ripgrep");
            }
            ComposeOutcome::Ready(_) => {
                panic!("hooks must force a client gate, not compose straight to Ready")
            }
        }
    }

    #[test]
    fn daemon_collected_packages_alone_still_route_to_ready() {
        use crate::core::compose::{Composable, Contribution, Error};

        struct ProjectPkgOnly;
        impl Composable for ProjectPkgOnly {
            fn contribute(
                self,
                _env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
            ) -> Result<Contribution, Error> {
                let src = Source::Project {
                    path: paths::HostPath::try_new("/proj").unwrap(),
                };
                let mut c = Contribution::new();
                c.push_package(ProvenancedPackage::new("ripgrep", src));
                Ok(c)
            }
        }

        let mut composer = SessionComposer::new(WireContribution::default());
        composer.add(ProjectPkgOnly).unwrap();
        let res = unwrap_ready(
            composer
                .compose(nil_id(), ComposeOptions::default())
                .unwrap(),
        );
        assert_eq!(res.packages().len(), 1);
        assert!(
            res.lifecycle_hooks().is_empty(),
            "expected empty, got {:?}",
            res.lifecycle_hooks()
        );
    }

    fn stash_with_one_var(value: &str) -> (PendingComposeState, SessionId) {
        use crate::core::primitives::{ResolvedVar, VarValue};
        let id = SessionId::parse_str("00000000-0000-0000-0000-000000000042").unwrap();
        let resolved =
            ResolvedVar::resolve_with("PROJECT_VAR".into(), VarValue::specified(value), |_| {
                Err(std::env::VarError::NotPresent)
            })
            .unwrap();
        let pv = ProvenancedVar::new(
            resolved,
            Source::Project {
                path: paths::HostPath::try_new("/proj").unwrap(),
            },
        );
        let mut pending_vars = BTreeMap::new();
        pending_vars.insert(PendingId::new(0), pv);
        let state = PendingComposeState {
            daemon_packages: Vec::new(),
            pending_hooks: BTreeMap::new(),
            pending_vars,
            pending_attachments: BTreeMap::new(),
            client_contribution: WireContribution::default(),
        };
        (state, id)
    }

    #[test]
    fn resume_from_verdict_keeps_approved_var() {
        let (state, id) = stash_with_one_var("from-project");
        let verdict = ContributionVerdict {
            session_id: id,
            vars: vec![WireVarVerdict::Approved {
                id: PendingId::new(0),
                value: WireResolvedVar {
                    name: "PROJECT_VAR".into(),
                    value: "approved-value".into(),
                    carries_user_data: true,
                },
            }],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let comp = resume_from_verdict(state, verdict).unwrap();
        assert_eq!(comp.vars().len(), 1);
        assert_eq!(comp.vars()[0].var().name(), "PROJECT_VAR");
        assert_eq!(comp.vars()[0].var().value(), "approved-value");
        assert!(matches!(comp.vars()[0].source(), Source::Project { .. },));
    }

    #[test]
    fn resume_from_verdict_drops_ignored_var() {
        let (state, id) = stash_with_one_var("v");
        let verdict = ContributionVerdict {
            session_id: id,
            vars: vec![WireVarVerdict::Ignored {
                id: PendingId::new(0),
                name: "PROJECT_VAR".into(),
            }],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let comp = resume_from_verdict(state, verdict).unwrap();
        assert!(
            comp.vars().is_empty(),
            "expected empty, got {:?}",
            comp.vars()
        );
    }

    #[test]
    fn resume_from_verdict_denied_var_aborts() {
        let (state, id) = stash_with_one_var("v");
        let verdict = ContributionVerdict {
            session_id: id,
            vars: vec![WireVarVerdict::Denied {
                id: PendingId::new(0),
                name: "PROJECT_VAR".into(),
            }],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let err = resume_from_verdict(state, verdict).unwrap_err();
        match err {
            ComposeError::Denied { what, from } => {
                assert_eq!(what, "PROJECT_VAR");
                assert!(matches!(from, Source::Project { .. }));
            }
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    #[test]
    fn resume_from_verdict_unknown_pending_id_errors() {
        let (state, id) = stash_with_one_var("v");
        let verdict = ContributionVerdict {
            session_id: id,
            vars: vec![WireVarVerdict::Approved {
                id: PendingId::new(99),
                value: WireResolvedVar {
                    name: "PROJECT_VAR".into(),
                    value: "v".into(),
                    carries_user_data: true,
                },
            }],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let err = resume_from_verdict(state, verdict).unwrap_err();
        assert!(
            matches!(err, ComposeError::InvalidWireItem { what, .. } if what.contains("unknown")),
            "expected InvalidWireItem(unknown), got {err:?}",
        );
    }

    #[test]
    fn resume_from_verdict_missing_entry_errors() {
        let (state, id) = stash_with_one_var("v");
        let verdict = ContributionVerdict {
            session_id: id,
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let err = resume_from_verdict(state, verdict).unwrap_err();
        assert!(
            matches!(err, ComposeError::InvalidWireItem { what, .. } if what.contains("missing")),
            "expected InvalidWireItem(missing), got {err:?}",
        );
    }

    #[test]
    fn resume_from_verdict_empty_inputs_yields_empty_composition() {
        let state = PendingComposeState {
            daemon_packages: Vec::new(),
            pending_hooks: BTreeMap::new(),
            pending_vars: BTreeMap::new(),
            pending_attachments: BTreeMap::new(),
            client_contribution: WireContribution::default(),
        };
        let verdict = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let comp = resume_from_verdict(state, verdict).unwrap();
        assert!(
            comp.vars().is_empty(),
            "expected empty, got {:?}",
            comp.vars()
        );
        assert!(
            comp.attachments().is_empty(),
            "expected empty, got {:?}",
            comp.attachments()
        );
        assert!(
            comp.packages().is_empty(),
            "expected empty, got {:?}",
            comp.packages()
        );
        assert!(
            comp.lifecycle_hooks().is_empty(),
            "expected empty, got {:?}",
            comp.lifecycle_hooks()
        );
    }

    fn state_with_one_package_and_hook() -> PendingComposeState {
        use crate::core::lifecyclehook::{HookScript, LifecycleHook};
        let src = Source::Project {
            path: paths::HostPath::try_new("/proj").unwrap(),
        };
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::inline("echo hi"))
            .build()
            .unwrap();
        PendingComposeState {
            daemon_packages: vec![ProvenancedPackage::new("ripgrep", src.clone())],
            pending_vars: BTreeMap::new(),
            pending_attachments: BTreeMap::new(),
            pending_hooks: [(PendingId::new(0), ProvenancedHook::new(hook, src))]
                .into_iter()
                .collect(),
            client_contribution: WireContribution::default(),
        }
    }

    #[test]
    fn resume_from_verdict_passes_packages_and_keeps_approved_hooks() {
        use crate::wire::policy::WireHookVerdict;
        let verdict = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![WireHookVerdict::Approved {
                id: PendingId::new(0),
            }],
        };
        let comp = resume_from_verdict(state_with_one_package_and_hook(), verdict).unwrap();
        assert_eq!(comp.packages().len(), 1);
        assert_eq!(comp.packages()[0].package(), "ripgrep");
        assert_eq!(comp.lifecycle_hooks().len(), 1);
    }

    /// A client that predates the hooks gate sends no hook decisions, so silence must mean
    /// "do not run".
    #[test]
    fn resume_from_verdict_drops_hooks_with_no_verdict() {
        let verdict = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let comp = resume_from_verdict(state_with_one_package_and_hook(), verdict).unwrap();
        assert_eq!(comp.packages().len(), 1);
        assert!(
            comp.lifecycle_hooks().is_empty(),
            "a hook with no verdict must not run",
        );
    }

    #[test]
    fn resume_from_verdict_ignores_or_denies_hooks() {
        use crate::wire::policy::WireHookVerdict;
        let ignored = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![WireHookVerdict::Ignored {
                id: PendingId::new(0),
            }],
        };
        let comp = resume_from_verdict(state_with_one_package_and_hook(), ignored).unwrap();
        assert!(
            comp.lifecycle_hooks().is_empty(),
            "expected empty, got {:?}",
            comp.lifecycle_hooks()
        );

        let denied = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![WireHookVerdict::Denied {
                id: PendingId::new(0),
            }],
        };
        let err = resume_from_verdict(state_with_one_package_and_hook(), denied)
            .expect_err("a denied hook must abort the resume");
        assert!(matches!(err, ComposeError::Denied { .. }), "got: {err:?}");
    }

    #[test]
    fn resume_from_verdict_rejects_unknown_hook_id() {
        use crate::wire::policy::WireHookVerdict;
        let verdict = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![WireHookVerdict::Approved {
                id: PendingId::new(99),
            }],
        };
        let err = resume_from_verdict(state_with_one_package_and_hook(), verdict)
            .expect_err("unknown pending id must fault");
        assert!(
            matches!(err, ComposeError::InvalidWireItem { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn resume_from_verdict_merges_client_wire_contribution() {
        let client = WireContribution {
            vars: vec![WireSessionVar {
                var: WireResolvedVar {
                    name: "EDITOR".into(),
                    value: "hx".into(),
                    carries_user_data: true,
                },
                source: WireSource::UserLoadout { name: "dev".into() },
            }],
            ..Default::default()
        };
        let state = PendingComposeState {
            daemon_packages: Vec::new(),
            pending_hooks: BTreeMap::new(),
            pending_vars: BTreeMap::new(),
            pending_attachments: BTreeMap::new(),
            client_contribution: client,
        };
        let verdict = ContributionVerdict {
            session_id: SessionId::nil(),
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        let comp = resume_from_verdict(state, verdict).unwrap();
        assert_eq!(comp.vars().len(), 1);
        assert_eq!(comp.vars()[0].var().name(), "EDITOR");
    }

    #[test]
    fn client_vars_appear_in_merged_composition() {
        let client = WireContribution {
            vars: vec![WireSessionVar {
                var: WireResolvedVar {
                    name: "EDITOR".into(),
                    value: "hx".into(),
                    carries_user_data: true,
                },
                source: WireSource::UserLoadout { name: "dev".into() },
            }],
            ..Default::default()
        };
        let composer = SessionComposer::new(client);
        let res = unwrap_ready(
            composer
                .compose(nil_id(), ComposeOptions::default())
                .unwrap(),
        );
        assert_eq!(res.vars().len(), 1);
        let merged = &res.vars()[0];
        assert_eq!(merged.var().name(), "EDITOR");
        assert_eq!(merged.var().value(), "hx");
        assert_eq!(merged.source(), &user_loadout());
    }

    #[test]
    fn daemon_composes_from_received_spec_keeping_absent_lists_apart() {
        use crate::core::compose::{Composable, Contribution, Error};
        use crate::core::lifecyclehook::{HookScript, LifecycleHook};
        use crate::core::primitives::{ResolvedVar, StrictVarName, VarValue};
        use crate::core::source::{ProvenancedHook, ProvenancedVar};
        use crate::wire::primitives::WireVarSpec;
        use crate::wire::request::WireBoxEntry;

        struct ProjectSession;
        impl Composable for ProjectSession {
            fn contribute(
                self,
                _env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
            ) -> Result<Contribution, Error> {
                let src = Source::Project {
                    path: paths::HostPath::try_new("/proj").unwrap(),
                };
                let mut c = Contribution::new();
                c.push_package(ProvenancedPackage::new("ripgrep", src.clone()));
                for (name, value) in [("EDITOR", "vi"), ("KEEP", "kept")] {
                    let var = ResolvedVar::resolve_with(
                        name.to_owned(),
                        VarValue::specified(value),
                        |_| Err(std::env::VarError::NotPresent),
                    )?;
                    c.push_var(ProvenancedVar::new(var, src.clone()));
                }
                let hook = LifecycleHook::builder()
                    .with_on_activate(HookScript::inline("echo session"))
                    .build()
                    .expect("hook has a callback");
                c.push_hook(ProvenancedHook::new(hook, src));
                Ok(c)
            }
        }

        let project = || paths::HostPath::try_new("/proj").unwrap();
        let compose = |entry: WireBoxEntry| {
            let mut composer = SessionComposer::new(WireContribution {
                entry: Some(Box::new(entry)),
                ..WireContribution::default()
            });
            composer.add(ProjectSession).unwrap();
            match composer
                .compose(nil_id(), ComposeOptions::default())
                .unwrap()
            {
                ComposeOutcome::Pending { response, state } => (response, state),
                ComposeOutcome::Ready(_) => panic!("project vars must reach the gate"),
            }
        };

        let mut entry = WireBoxEntry::new("default", "session", project());
        entry.packages = Some(vec!["ripgrep".into(), "jq".into()]);
        entry.env_vars = Some(
            [(
                StrictVarName::try_new("EDITOR").unwrap(),
                VarValue::specified("hx"),
            )]
            .into(),
        );
        entry.lifecycle_hooks = Some(Vec::new());
        let (response, state) = compose(entry);
        let packages: Vec<&str> = state
            .daemon_packages
            .iter()
            .map(ProvenancedPackage::package)
            .collect();
        assert_eq!(packages, ["ripgrep", "jq"], "packages add, each once");
        let vars: Vec<(&str, &WireVarSpec)> = response
            .vars
            .iter()
            .map(|v| (v.name.as_str(), &v.spec))
            .collect();
        assert_eq!(vars.len(), 2, "{vars:?}");
        assert!(vars.iter().any(|(name, spec)| *name == "EDITOR"
            && matches!(spec, WireVarSpec::Specified { value } if value == "hx")));
        assert!(vars.iter().any(|(name, _)| *name == "KEEP"));
        assert!(
            response.lifecycle_hooks.is_empty(),
            "a present empty hook list leaves the project none: {:?}",
            response.lifecycle_hooks
        );
        assert_eq!(response.attachments, []);
        assert_eq!(state.client_contribution.entry, None);

        let (response, state) = compose(WireBoxEntry::new("default", "session", project()));
        assert_eq!(state.daemon_packages.len(), 1);
        assert_eq!(response.vars.len(), 2);
        assert!(response.vars.iter().any(|v| v.name == "EDITOR"
            && matches!(&v.spec, WireVarSpec::Specified { value } if value == "vi")));
        assert_eq!(response.lifecycle_hooks.len(), 1);
    }

    #[test]
    fn compose_entry_sets_each_env_var() {
        use crate::core::compose::{Composable, Contribution, Error};
        use crate::core::primitives::{ResolvedVar, StrictVarName, VarValue};
        use crate::core::source::ProvenancedVar;
        use crate::wire::primitives::WireVarSpec;
        use crate::wire::request::WireBoxEntry;

        struct ProjectVars;
        impl Composable for ProjectVars {
            fn contribute(
                self,
                _env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
            ) -> Result<Contribution, Error> {
                let src = Source::Project {
                    path: paths::HostPath::try_new("/proj").unwrap(),
                };
                let mut c = Contribution::new();
                for (name, value) in [("EDITOR", "vi"), ("KEEP", "kept")] {
                    let var = ResolvedVar::resolve_with(
                        name.to_owned(),
                        VarValue::specified(value),
                        |_| Err(std::env::VarError::NotPresent),
                    )?;
                    c.push_var(ProvenancedVar::new(var, src.clone()));
                }
                Ok(c)
            }
        }

        let mut entry = WireBoxEntry::new(
            "default",
            "session",
            paths::HostPath::try_new("/proj").unwrap(),
        );
        entry.env_vars = Some(
            [
                (
                    StrictVarName::try_new("EDITOR").unwrap(),
                    VarValue::specified("hx"),
                ),
                (
                    StrictVarName::try_new("http_proxy").unwrap(),
                    VarValue::specified("http://proxy:3128"),
                ),
            ]
            .into(),
        );
        let loadout_var = WireSessionVar {
            var: WireResolvedVar {
                name: "no_proxy".into(),
                value: "localhost".into(),
                carries_user_data: false,
            },
            source: WireSource::UserLoadout { name: "dev".into() },
        };
        let sent = WireContribution {
            vars: vec![loadout_var.clone()],
            entry: Some(Box::new(entry)),
            ..WireContribution::default()
        };
        let json = serde_json_lenient::to_string(&sent).unwrap();
        assert!(json.contains(r#""env_vars":[{"#), "got: {json}");
        let received: WireContribution = serde_json_lenient::from_str(&json).unwrap();
        assert_eq!(received, sent);

        let mut composer = SessionComposer::new(received);
        composer.add(ProjectVars).unwrap();
        let ComposeOutcome::Pending { response, state } = composer
            .compose(nil_id(), ComposeOptions::default())
            .unwrap()
        else {
            panic!("project vars must reach the gate");
        };
        let mut vars: Vec<(&str, &str)> = response
            .vars
            .iter()
            .map(|v| match &v.spec {
                WireVarSpec::Specified { value } => (v.name.as_str(), value.as_str()),
                other => panic!("unexpected spec {other:?}"),
            })
            .collect();
        vars.sort_unstable();
        assert_eq!(
            vars,
            [
                ("EDITOR", "hx"),
                ("KEEP", "kept"),
                ("http_proxy", "http://proxy:3128"),
            ],
            "each env_vars variable once, over the project's"
        );
        assert_eq!(state.client_contribution.vars, [loadout_var]);
    }
}
