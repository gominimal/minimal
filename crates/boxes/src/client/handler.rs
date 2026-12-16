//! Client-side gating of the daemon's [`ContributionResponse`] against the user's policy.
//!
//! Vars are gated first, and the approved ones join the expansion context for attachment sources in
//! the same response. Lifecycle hooks are gated last, per project root rather than per script,
//! because a hook is arbitrary code and a project's hooks are approved as a set.
//!
//! Verdicts are correlated by `id`, not slice position, because hook-routed items land at the
//! end.

use crate::core::compose::{
    AttachmentAnchors, ComposeError, ComposeOptions, HookDomain, PendingAttachmentFile, PendingVar,
    SessionVar, expand_attachment_sources,
};
use crate::core::decision::{CheckOutcome, Decision, ItemDecision};
use crate::core::enumerate::enumerate_attachment_files;
use crate::core::hooks::{PolicyHooks, Unapproved};
use crate::core::policy::{
    AttachmentsPolicy, ExpandedAttachmentsPolicy, HooksPolicy, UserPolicy, VarsPolicy,
};
use crate::core::primitives::{Attachment, AttachmentDest};
use crate::core::source::{Provenanced, ProvenancedAttachment, Source};
use crate::wire::policy::{WireAttachmentVerdict, WireHookVerdict, WireVarVerdict};
use crate::wire::primitives::{WirePendingAttachment, WirePendingHook, WirePendingVar};
use crate::wire::request::{ContributionResponse, ContributionVerdict};

/// Gate the daemon's pending items against `policy`, prompting via
/// `hooks` for anything the policy can't auto-decide, and emit a
/// [`ContributionVerdict`] to ship back to the daemon.
///
/// `gated_vars` is the client's already-gated var set from the
/// loadout phase; pending attachment sources may reference both those
/// and any vars approved in this response.
///
/// # Errors
///
/// See [`ComposeError`]. On [`ComposeError::Aborted`] (a hook
/// returned [`HookResult::Abort`]) the caller should skip
/// `SubmitVerdict` and send `AbortSession` instead so the daemon
/// releases its pending stash entry.
///
/// [`HookResult::Abort`]: crate::core::hooks::HookResult::Abort
pub fn handle_response(
    response: ContributionResponse,
    gated_vars: &[SessionVar],
    policy: UserPolicy,
    hooks: &dyn PolicyHooks,
    options: ComposeOptions,
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(ContributionVerdict, UserPolicy), ComposeError> {
    let session_id = response.session_id;
    let (vars_policy, attachments_policy, hooks_policy) = policy.into_parts();

    let (var_out, vars_policy) = gate_pending_vars(response.vars, vars_policy, hooks, env)?;

    let combined_vars: Vec<SessionVar> =
        gated_vars.iter().cloned().chain(var_out.approved).collect();

    let (attachment_verdicts, attachments_policy) = gate_pending_attachments(
        response.attachments,
        attachments_policy,
        hooks,
        options,
        &combined_vars,
        env,
    )?;

    // Hooks gate last so its policy patterns can expand against the
    // same resolved var set the attachment gate used.
    let (hook_verdicts, hooks_policy) = gate_pending_hooks(
        response.lifecycle_hooks,
        hooks_policy,
        hooks,
        &combined_vars,
        env,
    )?;

    let final_policy = UserPolicy::empty()
        .with_vars(vars_policy)
        .with_attachments(attachments_policy)
        .with_hooks(hooks_policy);

    Ok((
        ContributionVerdict {
            session_id,
            vars: var_out.verdicts,
            attachments: attachment_verdicts,
            lifecycle_hooks: hook_verdicts,
        },
        final_policy,
    ))
}

/// One project whose hooks still need a decision: the root path the prompt shows, the original
/// [`Source`] (so a re-check after the prompt matches what the policy first saw), and the ids
/// waiting on the decision.
type UndecidedProject = (
    camino::Utf8PathBuf,
    Source,
    Vec<crate::wire::primitives::PendingId>,
);

/// Gate the daemon's pending lifecycle hooks against the hooks policy.
///
/// Decisions are per project: a project's hooks are approved or refused as a set, so it prompts
/// once and cannot end up half-approved.
fn gate_pending_hooks(
    pending: Vec<WirePendingHook>,
    policy: HooksPolicy,
    hooks: &dyn PolicyHooks,
    combined_vars: &[SessionVar],
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(Vec<WireHookVerdict>, HooksPolicy), ComposeError> {
    if pending.is_empty() {
        return Ok((Vec::new(), policy));
    }
    let home_fallback = env("HOME").ok();
    let expanded = policy.expand_with(combined_vars, home_fallback.as_deref())?;

    // An (id, source) pair stands in for the hook: the daemon holds it and only needs a verdict.
    let mut verdicts: Vec<WireHookVerdict> = Vec::with_capacity(pending.len());
    // Distinct projects still needing a decision, in first-seen order.
    let mut unapproved: Vec<UndecidedProject> = Vec::new();
    for p in pending {
        let source: Source = p.source.into();
        match expanded.check(HookRef {
            id: p.id,
            source: source.clone(),
        }) {
            CheckOutcome::Decided(Decision::Allowed(h)) => {
                verdicts.push(WireHookVerdict::Approved { id: h.id });
            }
            CheckOutcome::Decided(Decision::Denied(h)) => {
                verdicts.push(WireHookVerdict::Denied { id: h.id });
            }
            CheckOutcome::Decided(Decision::Ignored) => {
                verdicts.push(WireHookVerdict::Ignored { id: p.id });
            }
            CheckOutcome::NeedsApproval(h) => {
                // Only `Source::Project` reaches here — the other two
                // variants are always decided — so the path is present.
                let root = match &h.source {
                    Source::Project { path } => path.as_utf8_path().to_owned(),
                    other => {
                        return Err(ComposeError::InvalidWireItem {
                            what: "lifecycle hook needing approval from a non-project source",
                            context: format!("{other:?}"),
                        });
                    }
                };
                match unapproved.iter_mut().find(|(p, _, _)| *p == root) {
                    Some((_, _, ids)) => ids.push(h.id),
                    None => unapproved.push((root, h.source, vec![h.id])),
                }
            }
        }
    }
    if unapproved.is_empty() {
        return Ok((verdicts, policy));
    }

    let view: Vec<Unapproved<'_, camino::Utf8Path>> = unapproved
        .iter()
        .map(|(root, source, _)| Unapproved {
            item: root.as_path(),
            source,
        })
        .collect();
    let (decisions, policy) = crate::core::compose::prompt_hook_hook(hooks, policy, &view)?;

    let expanded = policy.expand_with(combined_vars, home_fallback.as_deref())?;
    for ((root, source, ids), decision) in unapproved.into_iter().zip(decisions) {
        for id in ids {
            let verdict = match decision {
                ItemDecision::AllowOnce => WireHookVerdict::Approved { id },
                ItemDecision::IgnoreOnce => WireHookVerdict::Ignored { id },
                ItemDecision::UseRule => match expanded.check(HookRef {
                    id,
                    source: source.clone(),
                }) {
                    CheckOutcome::Decided(Decision::Allowed(h)) => {
                        WireHookVerdict::Approved { id: h.id }
                    }
                    CheckOutcome::Decided(Decision::Denied(h)) => {
                        WireHookVerdict::Denied { id: h.id }
                    }
                    CheckOutcome::Decided(Decision::Ignored) => WireHookVerdict::Ignored { id },
                    CheckOutcome::NeedsApproval(_) => {
                        return Err(ComposeError::use_rule_undecided(
                            HookDomain::Hook,
                            format!("lifecycle hooks from project `{root}`"),
                        ));
                    }
                },
            };
            verdicts.push(verdict);
        }
    }
    Ok((verdicts, policy))
}

/// The minimum a hook needs to face the policy: its id and its source. The hook body stays on the
/// daemon.
#[derive(Clone, Debug)]
struct HookRef {
    id: crate::wire::primitives::PendingId,
    source: Source,
}

impl Provenanced for HookRef {
    fn source(&self) -> &Source {
        &self.source
    }
}

/// The wire verdict for one pending var, and the [`SessionVar`] to chain into attachment expansion
/// when it was allowed.
struct VarOutcome {
    verdict: WireVarVerdict,
    approval: Option<SessionVar>,
}

/// Output of [`gate_pending_vars`].
struct VarGateOutput {
    verdicts: Vec<WireVarVerdict>,
    approved: Vec<SessionVar>,
}

impl VarGateOutput {
    fn with_capacity(n: usize) -> Self {
        Self {
            verdicts: Vec::with_capacity(n),
            approved: Vec::new(),
        }
    }

    fn push(&mut self, outcome: VarOutcome) {
        if let Some(sv) = outcome.approval {
            self.approved.push(sv);
        }
        self.verdicts.push(outcome.verdict);
    }
}

fn gate_pending_vars(
    pending: Vec<WirePendingVar>,
    policy: VarsPolicy,
    hooks: &dyn PolicyHooks,
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(VarGateOutput, VarsPolicy), ComposeError> {
    // Fails fast on the first env-lookup miss for an `Inherit` spec.
    let pending: Vec<PendingVar> = pending
        .into_iter()
        .map(|w| PendingVar::from_wire(w, env))
        .collect::<Result<_, _>>()?;

    let (mut out, unapproved) = partition_var_classifications(
        pending.len(),
        pending.into_iter().map(|p| classify_var(&policy, p)),
    );
    if unapproved.is_empty() {
        return Ok((out, policy));
    }

    let view: Vec<Unapproved<'_, str>> = unapproved
        .iter()
        .map(|p| Unapproved {
            item: p.name(),
            source: p.provenanced().source(),
        })
        .collect();
    let (decisions, policy) = crate::core::compose::prompt_var_hook(hooks, policy, &view)?;

    // UseRule re-routes through the classifier, which cannot produce `Pending` again because the
    // hook is the last word.
    for (p, d) in unapproved.into_iter().zip(decisions) {
        out.push(apply_var_decision(&policy, p, d)?);
    }
    Ok((out, policy))
}

fn partition_var_classifications(
    capacity: usize,
    classifications: impl IntoIterator<Item = VarClassification>,
) -> (VarGateOutput, Vec<PendingVar>) {
    let mut out = VarGateOutput::with_capacity(capacity);
    let mut unapproved = Vec::new();
    for c in classifications {
        match c {
            VarClassification::Decided(outcome) => out.push(outcome),
            VarClassification::Pending(p) => unapproved.push(p),
        }
    }
    (out, unapproved)
}

/// `UseRule` routes back through the classifier, and a still-undecidable result is a hook
/// contract violation.
fn apply_var_decision(
    policy: &VarsPolicy,
    pending: PendingVar,
    decision: ItemDecision,
) -> Result<VarOutcome, ComposeError> {
    match decision {
        ItemDecision::AllowOnce => {
            let approval = SessionVar::from_provenanced(pending.provenanced().clone());
            Ok(VarOutcome {
                verdict: pending.into_approved_verdict(),
                approval: Some(approval),
            })
        }
        ItemDecision::IgnoreOnce => {
            let name = pending.name().to_owned();
            let (id, _pv) = pending.into_parts();
            Ok(VarOutcome {
                verdict: WireVarVerdict::Ignored { id, name },
                approval: None,
            })
        }
        ItemDecision::UseRule => match classify_var(policy, pending) {
            VarClassification::Decided(outcome) => Ok(outcome),
            VarClassification::Pending(p) => Err(ComposeError::use_rule_undecided(
                HookDomain::Var,
                format!("variable `{}`", p.name()),
            )),
        },
    }
}

enum VarClassification {
    Decided(VarOutcome),
    Pending(PendingVar),
}

fn classify_var(policy: &VarsPolicy, pending: PendingVar) -> VarClassification {
    // Captured before `policy.check` because the `Decision::Ignored` arm consumes the item
    // without handing it back.
    let name = pending.name().to_owned();
    let (id, pv) = pending.into_parts();
    // A value that does not pull from the user's environment, such as a literal or an
    // `inherit-with-default` that fell back, is no data-leak vector, so skip the policy and
    // auto-approve. `gate_vars` in compose.rs makes the same skip for loadout vars.
    if !pv.var().carries_user_data() {
        let approval = Some(SessionVar::from_provenanced(pv.clone()));
        return VarClassification::Decided(VarOutcome {
            verdict: PendingVar::reassemble(id, pv).into_approved_verdict(),
            approval,
        });
    }
    match policy.check(&name, pv) {
        CheckOutcome::Decided(Decision::Allowed(pv)) => {
            let approval = Some(SessionVar::from_provenanced(pv.clone()));
            VarClassification::Decided(VarOutcome {
                verdict: PendingVar::reassemble(id, pv).into_approved_verdict(),
                approval,
            })
        }
        CheckOutcome::Decided(Decision::Denied(pv)) => VarClassification::Decided(VarOutcome {
            verdict: PendingVar::reassemble(id, pv).into_denied_verdict(),
            approval: None,
        }),
        CheckOutcome::Decided(Decision::Ignored) => VarClassification::Decided(VarOutcome {
            verdict: WireVarVerdict::Ignored { id, name },
            approval: None,
        }),
        CheckOutcome::NeedsApproval(pv) => {
            VarClassification::Pending(PendingVar::reassemble(id, pv))
        }
    }
}

fn gate_pending_attachments(
    pending: Vec<WirePendingAttachment>,
    policy: AttachmentsPolicy,
    hooks: &dyn PolicyHooks,
    options: ComposeOptions,
    combined_vars: &[SessionVar],
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(Vec<WireAttachmentVerdict>, AttachmentsPolicy), ComposeError> {
    if pending.is_empty() {
        return Ok((Vec::new(), policy));
    }
    let home_fallback = env("HOME").ok();
    let home_fallback = home_fallback.as_deref();
    // No loadouts directory: the daemon sends only Package and Project items, so `$LOADOUT_ROOT`
    // is refused rather than anchored somewhere arbitrary.
    let anchors = AttachmentAnchors::home(home_fallback);

    let mut expanded_policy = policy.expand_with(combined_vars, home_fallback)?;

    // Unapproved files batch into one queue so the hook prompts once per response.
    let (mut verdicts, unapproved) = enumerate_and_classify_attachments(
        pending,
        &expanded_policy,
        combined_vars,
        anchors,
        options.follow_symlinks,
    )?;
    if unapproved.is_empty() {
        return Ok((verdicts, policy));
    }

    // Re-expand in case the hook updated the policy.
    let view: Vec<Unapproved<'_, camino::Utf8Path>> = unapproved
        .iter()
        .map(|p| Unapproved {
            item: p.file().user_facing().as_utf8_path(),
            source: p.file().source(),
        })
        .collect();
    let (decisions, policy, policy_updated) =
        crate::core::compose::prompt_attachment_hook(hooks, policy, &view)?;
    if policy_updated {
        expanded_policy = policy.expand_with(combined_vars, home_fallback)?;
    }

    for (pending, decision) in unapproved.into_iter().zip(decisions) {
        verdicts.push(apply_attachment_decision(
            &expanded_policy,
            pending,
            decision,
        )?);
    }
    Ok((verdicts, policy))
}

fn enumerate_and_classify_attachments(
    pending: Vec<WirePendingAttachment>,
    policy: &ExpandedAttachmentsPolicy,
    combined_vars: &[SessionVar],
    anchors: AttachmentAnchors<'_>,
    follow_symlinks: bool,
) -> Result<(Vec<WireAttachmentVerdict>, Vec<PendingAttachmentFile>), ComposeError> {
    let mut verdicts: Vec<WireAttachmentVerdict> = Vec::new();
    let mut unapproved: Vec<PendingAttachmentFile> = Vec::new();
    for p in pending {
        let id = p.id;
        let provenance: Source = p.source.into();
        let dest = AttachmentDest::try_new(p.destination.as_utf8_path().to_path_buf())
            .map_err(|source| ComposeError::InvalidPendingAttachmentDest { source })?;
        // Captured before `source_pattern` moves, to name it in the "no host-anchored walk root"
        // error.
        let pattern_display = p.source_pattern.clone();
        // Only daemon-side attachments reach here. `ProvenancedAttachment::new` stamps
        // `follow_symlinks: None`, which resolves to the compose default at expand time.
        let pp = ProvenancedAttachment::new(Attachment::new(p.source_pattern, dest), provenance);
        let expanded =
            expand_attachment_sources(vec![pp], combined_vars, anchors, follow_symlinks)?;
        // Captured before `enumerate_attachment_files` consumes `expanded`, for the synthetic Ignored
        // verdict when the walk yields zero files.
        let synthetic_host_path = expanded
            .first()
            .and_then(|epp| epp.source.walk_root())
            .and_then(|hp| paths::HostAbsPath::try_new(hp.as_utf8_path().to_path_buf()).ok());
        let files = enumerate_attachment_files(expanded)?;
        let mut emitted_for_id = false;
        for pf in files {
            emitted_for_id = true;
            match classify_attachment_file(policy, PendingAttachmentFile::new(id, pf)) {
                AttachmentClassification::Decided(verdict) => verdicts.push(verdict),
                AttachmentClassification::Pending(p) => unapproved.push(p),
            }
        }
        // The daemon requires at least one verdict per pending id, so an attachment that matched no
        // files gets a synthetic `Ignored` naming the walk root. When the walk root is not a
        // canonical absolute path (pathological patterns like `**/*`), fail here naming the id and
        // pattern, because the daemon's `verdict missing entry for pending attachment` is undebuggable.
        if !emitted_for_id {
            if let Some(host_path) = synthetic_host_path {
                verdicts.push(WireAttachmentVerdict::Ignored { id, host_path });
            } else {
                return Err(ComposeError::InvalidWireItem {
                    what: "pending attachment has no host-anchored walk root",
                    context: format!(
                        "pending id {id:?}, source pattern `{pattern_display}` \
                         — the pattern's literal prefix is not an absolute \
                         host path, so no Ignored verdict can be emitted; \
                         make the source pattern host-anchored (e.g. `/…` \
                         or `~/…`)"
                    ),
                });
            }
        }
    }
    Ok((verdicts, unapproved))
}

fn apply_attachment_decision(
    policy: &ExpandedAttachmentsPolicy,
    pending: PendingAttachmentFile,
    decision: ItemDecision,
) -> Result<WireAttachmentVerdict, ComposeError> {
    match decision {
        ItemDecision::AllowOnce => Ok(pending.into_approved_verdict()),
        ItemDecision::IgnoreOnce => {
            let (id, pf) = pending.into_parts();
            let host_path = pf.target_path;
            Ok(WireAttachmentVerdict::Ignored { id, host_path })
        }
        ItemDecision::UseRule => match classify_attachment_file(policy, pending) {
            AttachmentClassification::Decided(verdict) => Ok(verdict),
            AttachmentClassification::Pending(p) => Err(ComposeError::use_rule_undecided(
                HookDomain::Attachment,
                format!("path `{}`", p.file().target_path.as_str()),
            )),
        },
    }
}

enum AttachmentClassification {
    Decided(WireAttachmentVerdict),
    Pending(PendingAttachmentFile),
}

fn classify_attachment_file(
    policy: &ExpandedAttachmentsPolicy,
    pending: PendingAttachmentFile,
) -> AttachmentClassification {
    let (id, pf) = pending.into_parts();
    // Saved before `policy.check` consumes the file, because the Ignored arm does not get it back.
    let saved_target = pf.target_path.clone();
    let link = pf
        .link_path
        .as_ref()
        .map(|p| p.as_utf8_path().to_path_buf());
    let target = pf.target_path.as_utf8_path().to_path_buf();
    match policy.check(link.as_deref(), &target, pf) {
        CheckOutcome::Decided(Decision::Allowed(pf)) => AttachmentClassification::Decided(
            PendingAttachmentFile::new(id, pf).into_approved_verdict(),
        ),
        CheckOutcome::Decided(Decision::Denied(pf)) => AttachmentClassification::Decided(
            PendingAttachmentFile::new(id, pf).into_denied_verdict(),
        ),
        CheckOutcome::Decided(Decision::Ignored) => {
            AttachmentClassification::Decided(WireAttachmentVerdict::Ignored {
                id,
                host_path: saved_target,
            })
        }
        CheckOutcome::NeedsApproval(pf) => {
            AttachmentClassification::Pending(PendingAttachmentFile::new(id, pf))
        }
    }
}
