//! Contributions from loadouts, projects and packages, the policy gate that filters them, and the
//! resulting [`Composition`].

use core::fmt;
use std::collections::BTreeMap;

use crate::core::decision::{CheckOutcome, Decision, ItemDecision};
use crate::core::enumerate::{
    AttachmentFile, ExpandedProvenancedAttachment, enumerate_attachment_files,
};
use crate::core::hooks::{HookResult, PolicyHooks, Unapproved};
use crate::core::policy::{AttachmentsPolicy, UserPolicy, VarsPolicy};
use crate::core::primitives::{ResolvedAttachment, ResolvedVar, VarError};
use crate::core::source::{
    Provenanced, ProvenancedAttachment, ProvenancedHook, ProvenancedPackage, ProvenancedVar, Source,
};
use crate::wire::policy::{WireAttachmentVerdict, WireVarVerdict};
use crate::wire::primitives::{
    PendingId, WirePendingAttachment, WirePendingHook, WirePendingVar, WireSessionAttachment,
    WireSessionVar,
};

/// Errors from materializing a [`Contribution`] or merging two of them.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("variable contribution failed: {source}")]
    Var {
        #[from]
        source: crate::core::primitives::VarError,
    },
    #[error("attachment contribution failed: {source}")]
    Attachment {
        #[from]
        source: crate::core::primitives::AttachmentError,
    },
    #[error("lifecycle hook contribution failed: {source}")]
    LifecycleHook {
        #[from]
        source: crate::core::lifecyclehook::Error,
    },
    #[error("contribution merge conflict: {source}")]
    Conflict {
        #[from]
        source: Conflict,
    },
    /// Loadout names key per-loadout settings such as `follow_symlinks`, so they must be unique.
    #[error("loadout name `{name}` was already added to this composer")]
    DuplicateLoadout { name: String },
}

/// Two contributions disagree on a var value or an attachment destination.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum Conflict {
    #[error("{}", VarValueMismatchDisplay { name: name.as_str(), disagreeing_values })]
    VarValueMismatch {
        name: String,
        /// Every contributor of this name with its value, agreeing ones included. At least two.
        disagreeing_values: Vec<(Source, String)>,
    },
    #[error("{}", AttachmentSourceMismatchDisplay { dest, disagreeing_sources })]
    AttachmentSourceMismatch {
        dest: paths::SandboxRelPath,
        /// The `String` is the raw glob pattern before the gate and the resolved `host_path` after.
        disagreeing_sources: Vec<(Source, String)>,
    },
    /// One destination is a path prefix of the other, so one attachment wants a file where the other
    /// expects a directory and `materialize_attachments_into_home` cannot create both.
    #[error(
        "{}",
        AttachmentDestPrefixCollisionDisplay {
            shorter,
            longer,
            contributors
        }
    )]
    AttachmentDestPrefixCollision {
        shorter: paths::SandboxRelPath,
        longer: paths::SandboxRelPath,
        /// Boxed to keep [`Conflict`] under the `result_large_err` size threshold.
        contributors: Box<[(Source, paths::SandboxRelPath); 2]>,
    },
}

struct VarValueMismatchDisplay<'a> {
    name: &'a str,
    disagreeing_values: &'a Vec<(Source, String)>,
}

impl fmt::Display for VarValueMismatchDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            disagreeing_values,
        } = self;
        write!(f, "variable `{name}` set to conflicting values:")?;
        for (source, value) in *disagreeing_values {
            write!(f, "\n  - {value:?} (from {source})")?;
        }
        // Merge has no override semantics, so another loadout value would only add a disagreeing
        // contributor. Dropping them all through the ignore list is the way out.
        write!(
            f,
            "\nhint: add `{name}` to your policy's ignore list \
             to drop all of these contributors"
        )
    }
}

struct AttachmentSourceMismatchDisplay<'a> {
    dest: &'a paths::SandboxRelPath,
    disagreeing_sources: &'a Vec<(Source, String)>,
}

impl fmt::Display for AttachmentSourceMismatchDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            dest,
            disagreeing_sources,
        } = self;
        write!(
            f,
            "attachment destination `{dest}` has conflicting sources:"
        )?;
        for (source, src) in *disagreeing_sources {
            write!(f, "\n  - {src:?} (from {source})")?;
        }
        // AttachmentsPolicy matches source paths, not destinations, so the hint must point at the
        // sources shown above.
        write!(
            f,
            "\nhint: add a pattern matching the conflicting source path(s) \
             above to your attachment policy's ignore list to drop both, \
             or remove one of the contributors"
        )
    }
}

struct AttachmentDestPrefixCollisionDisplay<'a> {
    shorter: &'a paths::SandboxRelPath,
    longer: &'a paths::SandboxRelPath,
    contributors: &'a [(Source, paths::SandboxRelPath); 2],
}

impl fmt::Display for AttachmentDestPrefixCollisionDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            shorter,
            longer,
            contributors,
        } = self;
        write!(
            f,
            "attachment destinations `{shorter}` and `{longer}` collide: \
             one wants a file where the other expects a directory"
        )?;
        for (source, dest) in *contributors {
            write!(f, "\n  - `{dest}` (from {source})")?;
        }
        write!(
            f,
            "\nhint: pick destinations that don't nest — e.g. move the \
             file target under a distinct name, or add a pattern \
             matching one contributor's source to your attachment policy's \
             ignore list to drop it"
        )
    }
}

mod conflict;

pub(crate) use conflict::*;

/// The vars, attachments, packages and lifecycle hooks one source contributes, before the gate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contribution {
    pub vars: Vec<ProvenancedVar>,
    pub attachments: Vec<ProvenancedAttachment>,
    pub packages: Vec<ProvenancedPackage>,
    pub lifecycle_hooks: Vec<ProvenancedHook>,
}

impl Contribution {
    /// Construct an empty contribution.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a var in place.
    pub fn push_var(&mut self, v: ProvenancedVar) {
        self.vars.push(v);
    }

    /// Append an attachment in place.
    pub fn push_attachment(&mut self, p: ProvenancedAttachment) {
        self.attachments.push(p);
    }

    /// Append a package in place.
    pub fn push_package(&mut self, p: ProvenancedPackage) {
        self.packages.push(p);
    }

    /// Append a lifecycle hook in place.
    pub fn push_hook(&mut self, h: ProvenancedHook) {
        self.lifecycle_hooks.push(h);
    }

    /// Overwrite the `follow_symlinks` override on every accumulated attachment.
    pub fn set_follow_symlinks_on_attachments(&mut self, follow: Option<bool>) {
        for p in std::mem::take(&mut self.attachments) {
            let (attachment, source, _) = p.into_parts();
            self.attachments
                .push(ProvenancedAttachment::new(attachment, source).with_follow_symlinks(follow));
        }
    }

    /// Concatenate vars, attachments and hooks and dedupe packages. Cross-contributor conflicts are
    /// detected after the gate in [`compose_contribution`], not here.
    ///
    /// # Errors
    ///
    /// None today. The `Result` is kept for an interactive resolution of a conflict.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "Result shape reserved for future interactive resolution"
    )]
    pub fn merge(&mut self, other: Contribution) -> Result<(), Conflict> {
        self.vars.extend(other.vars);
        self.attachments.extend(other.attachments);
        self.packages.extend(other.packages);
        dedupe_by_name(&mut self.packages, ProvenancedPackage::package);
        self.lifecycle_hooks.extend(other.lifecycle_hooks);
        Ok(())
    }

    /// Drop every package-sourced attachment and every package-sourced var that carries user data
    /// ([`ResolvedVar::carries_user_data`]).
    ///
    /// Entries from other sources stay, so an item requested by a package and by something else
    /// still composes in.
    ///
    /// [`ResolvedVar::carries_user_data`]: crate::core::primitives::ResolvedVar::carries_user_data
    pub fn drop_package_supplied_attachments_and_user_data_vars(&mut self) {
        use crate::core::source::{Provenanced, Source};
        self.attachments
            .retain(|p| !matches!(p.source(), Source::Package { .. }));
        self.vars.retain(|v| {
            !(matches!(v.source(), Source::Package { .. }) && v.var().carries_user_data())
        });
    }

    /// True when no items have been contributed in any domain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
            && self.attachments.is_empty()
            && self.packages.is_empty()
            && self.lifecycle_hooks.is_empty()
    }

    /// All vars contributed so far.
    #[must_use]
    pub fn vars(&self) -> &[ProvenancedVar] {
        &self.vars
    }

    /// All attachments contributed so far.
    #[must_use]
    pub fn attachments(&self) -> &[ProvenancedAttachment] {
        &self.attachments
    }

    /// All packages contributed so far.
    #[must_use]
    pub fn packages(&self) -> &[ProvenancedPackage] {
        &self.packages
    }

    /// All lifecycle hooks contributed so far.
    #[must_use]
    pub fn lifecycle_hooks(&self) -> &[ProvenancedHook] {
        &self.lifecycle_hooks
    }
}

/// Boxed env-lookup closure stored on a composer. `Send + Sync` so a composer can move to another
/// thread before it resolves.
pub type StoredEnv = Box<dyn Fn(&str) -> Result<String, std::env::VarError> + Send + Sync>;

/// Default env lookup used when callers don't override.
pub fn default_env() -> StoredEnv {
    Box::new(|name| std::env::var(name))
}

/// Env lookup for the daemon-side composer. Every lookup reports the name as present and empty,
/// so an `Inherit` var resolves without reading the daemon's environment. The placeholder value is
/// discarded and [`contribution_to_pending`] ships the original spec for the client to resolve.
pub fn deferring_env() -> StoredEnv {
    Box::new(|_name| Ok(String::new()))
}

/// A source of vars, attachments, packages and lifecycle hooks for a composer.
pub trait Composable {
    /// Produce this source's [`Contribution`], resolving inherited variables through `env`.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when a primitive fails its construction-time validation or an env
    /// lookup fails.
    fn contribute(
        self,
        env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Contribution, Error>;
}

/// Build a [`Contribution`] from a primitive set against one [`Source`], resolving each var
/// against `env`.
///
/// Vars follow [`ResolvedVar::resolve_with`]'s strict rule, where a bare [`VarValue::Inherit`]
/// the host has not set is an error. [`Loadout::contribute`] passes empty var maps and resolves
/// its own vars, because a loadout warns and drops that case.
///
/// [`Loadout::contribute`]: crate::core::loadout::Loadout::contribute
/// [`VarValue::Inherit`]: crate::core::primitives::VarValue::Inherit
/// [`ResolvedVar::resolve_with`]: crate::core::primitives::ResolvedVar::resolve_with
///
/// # Errors
///
/// Returns an [`Error`] when [`ResolvedVar::resolve_with`] fails.
pub fn contribute_primitives(
    source: &crate::core::source::Source,
    packages: Vec<String>,
    vars: std::collections::BTreeMap<
        crate::core::primitives::StrictVarName,
        crate::core::primitives::VarValue,
    >,
    vars_lenient: Vec<crate::core::primitives::LenientVarEntry>,
    attachments: crate::core::primitives::Attachments,
    lifecycle_hooks: Vec<crate::core::lifecyclehook::LifecycleHook>,
    env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Contribution, Error> {
    use crate::core::primitives::ResolvedVar;
    use crate::core::source::{
        ProvenancedAttachment, ProvenancedHook, ProvenancedPackage, ProvenancedVar,
    };

    let mut c = Contribution::new();
    for (name, value) in vars {
        let resolved = ResolvedVar::resolve_with(name.into_inner(), value, env)?;
        c.push_var(ProvenancedVar::new(resolved, source.clone()));
    }
    for entry in vars_lenient {
        let (name, value) = entry.into_parts();
        let resolved = ResolvedVar::resolve_with(name.into_inner(), value, env)?;
        c.push_var(ProvenancedVar::new(resolved, source.clone()));
    }
    for attachment in attachments {
        c.push_attachment(ProvenancedAttachment::new(attachment, source.clone()));
    }
    for pkg in packages {
        c.push_package(ProvenancedPackage::new(pkg, source.clone()));
    }
    for hook in lifecycle_hooks {
        c.push_hook(ProvenancedHook::new(hook, source.clone()));
    }
    Ok(c)
}

/// Errors raised by the composition pipeline.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ComposeError {
    /// `from` is not named `source` because thiserror would promote it to
    /// [`std::error::Error::source`].
    #[error("policy denied `{what}` (from {from})")]
    Denied { what: String, from: Source },
    #[error("user aborted session construction")]
    Aborted,
    #[error("policy hook contract violation: {kind} ({context})")]
    HookContract { kind: &'static str, context: String },
    /// A composer without a hook met an item the policy could not decide. This is a caller bug.
    #[error("non-user-origin `{what}` (from {from}) requires a policy hook, but none was provided")]
    HookRequired { what: String, from: Source },
    /// Accumulates every error from every `FileSet::resolve` walk.
    #[error("attachment enumeration produced {} error{}:{}", sources.len(), if sources.len() == 1 { "" } else { "s" }, DisplayJoin(sources))]
    AttachmentWalk {
        sources: Vec<crate::core::primitives::AttachmentError>,
    },
    #[error("invalid wire item: {what} ({context})")]
    InvalidWireItem { what: &'static str, context: String },
    #[error("invalid pending attachment destination: {source}")]
    InvalidPendingAttachmentDest {
        #[source]
        source: crate::core::primitives::AttachmentError,
    },
    #[error("attachment source expansion failed: {0}")]
    Expansion(#[from] crate::core::expansion::ExpandError),
    #[error("could not resolve pending var `{name}`: {source}")]
    VarResolution {
        name: String,
        #[source]
        source: std::env::VarError,
    },
    #[error("contribution merge conflict: {source}")]
    Conflict {
        #[from]
        #[source]
        source: Conflict,
    },
}

/// The kind of item a policy hook decides.
#[derive(Clone, Copy, Debug)]
pub enum HookDomain {
    Var,
    Attachment,
    Hook,
}

impl ComposeError {
    /// The error for a hook that answered `UseRule` for an item the policy cannot decide.
    #[must_use]
    pub fn use_rule_undecided(domain: HookDomain, item_label: String) -> Self {
        let kind = match domain {
            HookDomain::Var => "UseRule returned for a var the policy still cannot decide",
            HookDomain::Attachment => {
                "UseRule returned for an attachment file the policy still cannot decide"
            }
            HookDomain::Hook => {
                "UseRule returned for a project whose hooks the policy still cannot decide"
            }
        };
        Self::HookContract {
            kind,
            context: item_label,
        }
    }

    pub(crate) fn hook_decision_count_mismatch(
        domain: HookDomain,
        expected: usize,
        got: usize,
    ) -> Self {
        let kind = match domain {
            HookDomain::Var => "var-domain hook returned the wrong number of decisions",
            HookDomain::Attachment => {
                "attachment-domain hook returned the wrong number of decisions"
            }
            HookDomain::Hook => "lifecycle-hook-domain hook returned the wrong number of decisions",
        };
        Self::HookContract {
            kind,
            context: format!("expected {expected}, got {got}"),
        }
    }
}

struct DisplayJoin<'a, E: fmt::Display>(&'a [E]);

impl<E: fmt::Display> fmt::Display for DisplayJoin<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for e in self.0 {
            write!(f, "\n  - {e}")?;
        }
        Ok(())
    }
}

/// An environment variable that survived the policy gate. Only the gate or a [`WireSessionVar`]
/// can construct one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SessionVar(ProvenancedVar);

impl SessionVar {
    #[must_use]
    pub fn new(var: ResolvedVar, source: Source) -> Self {
        Self(ProvenancedVar::new(var, source))
    }

    #[must_use]
    pub fn from_provenanced(pv: ProvenancedVar) -> Self {
        Self(pv)
    }

    /// The variable that survived the policy gate.
    #[must_use]
    pub fn var(&self) -> &ResolvedVar {
        self.0.var()
    }

    /// Consume the [`SessionVar`] and return `(var, source)`.
    #[must_use]
    pub fn into_parts(self) -> (ResolvedVar, Source) {
        self.0.into_parts()
    }
}

impl Provenanced for SessionVar {
    fn source(&self) -> &Source {
        self.0.source()
    }
}

impl crate::core::expansion::VarLookup for [SessionVar] {
    fn lookup(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|v| v.var().name() == name)
            .map(|v| v.var().value())
    }
}

impl From<WireSessionVar> for SessionVar {
    fn from(v: WireSessionVar) -> Self {
        Self::new(v.var.into(), v.source.into())
    }
}

/// An attachment file that survived the policy gate, with its origin. Only the gate or a
/// [`WireSessionAttachment`] can construct one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SessionAttachment {
    attachment: ResolvedAttachment,
    source: Source,
}

impl SessionAttachment {
    #[must_use]
    pub fn new(attachment: ResolvedAttachment, source: Source) -> Self {
        Self { attachment, source }
    }

    /// The resolved attachment — host source path plus the destination
    /// relative to the sandbox user's home directory.
    #[must_use]
    pub fn attachment(&self) -> &ResolvedAttachment {
        &self.attachment
    }

    /// Consume the [`SessionAttachment`] and return `(attachment, source)`.
    #[must_use]
    pub fn into_parts(self) -> (ResolvedAttachment, Source) {
        (self.attachment, self.source)
    }
}

impl Provenanced for SessionAttachment {
    fn source(&self) -> &Source {
        &self.source
    }
}

impl From<WireSessionAttachment> for SessionAttachment {
    fn from(p: WireSessionAttachment) -> Self {
        Self {
            attachment: p.attachment.into(),
            source: p.source.into(),
        }
    }
}

/// A pending var from the daemon: its wire id and the [`ProvenancedVar`] the client resolved.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PendingVar {
    id: PendingId,
    var: ProvenancedVar,
}

impl PendingVar {
    /// Resolve a pending var from the daemon against the user's environment, through `env`.
    ///
    /// # Errors
    ///
    /// [`ComposeError::VarResolution`] when the var cannot be resolved, and
    /// [`ComposeError::InvalidWireItem`] for any other resolution failure.
    pub fn from_wire(
        wire: WirePendingVar,
        env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Self, ComposeError> {
        // Resolve against the user's env. The daemon ships the spec of an inherited var, never its
        // own value, so `carries_user_data` reflects whether the value came from the user's env.
        let resolved = ResolvedVar::resolve_with(wire.name, wire.spec.into(), env).map_err(
            |err| match err {
                VarError::ResolutionFailure { name, source } => {
                    ComposeError::VarResolution { name, source }
                }
                // Any other `VarError` maps to a recoverable error instead of panicking.
                other => ComposeError::InvalidWireItem {
                    what: "pending var resolution",
                    context: format!("{other}"),
                },
            },
        )?;
        Ok(Self {
            id: wire.id,
            var: ProvenancedVar::new(resolved, wire.source.into()),
        })
    }

    #[must_use]
    pub fn reassemble(id: PendingId, var: ProvenancedVar) -> Self {
        Self { id, var }
    }

    #[must_use]
    pub fn provenanced(&self) -> &ProvenancedVar {
        &self.var
    }

    #[must_use]
    pub fn name(&self) -> &str {
        self.var.var().name()
    }

    #[must_use]
    pub fn into_parts(self) -> (PendingId, ProvenancedVar) {
        (self.id, self.var)
    }

    #[must_use]
    pub fn into_approved_verdict(self) -> WireVarVerdict {
        let (resolved, _source) = self.var.into_parts();
        WireVarVerdict::Approved {
            id: self.id,
            value: resolved.into(),
        }
    }

    #[must_use]
    pub fn into_denied_verdict(self) -> WireVarVerdict {
        let (resolved, _source) = self.var.into_parts();
        let (name, _value) = resolved.into_parts();
        WireVarVerdict::Denied { id: self.id, name }
    }
}

/// A pending attachment file: its wire id and the [`AttachmentFile`] the client's walker produced.
pub struct PendingAttachmentFile {
    id: PendingId,
    file: AttachmentFile,
}

impl PendingAttachmentFile {
    #[must_use]
    pub fn new(id: PendingId, file: AttachmentFile) -> Self {
        Self { id, file }
    }

    #[must_use]
    pub fn file(&self) -> &AttachmentFile {
        &self.file
    }

    #[must_use]
    pub fn into_parts(self) -> (PendingId, AttachmentFile) {
        (self.id, self.file)
    }

    /// The daemon reuses `destination` verbatim so a directory mapping's files land at distinct
    /// sandbox paths.
    #[must_use]
    pub fn into_approved_verdict(self) -> WireAttachmentVerdict {
        WireAttachmentVerdict::Approved {
            id: self.id,
            host_path: self.file.target_path,
            destination: self.file.dest,
        }
    }

    #[must_use]
    pub fn into_denied_verdict(self) -> WireAttachmentVerdict {
        WireAttachmentVerdict::Denied {
            id: self.id,
            host_path: self.file.target_path,
        }
    }
}

/// Facts for the first-prompt banner of the attached shell. Carried apart from the vars so user
/// vars and user policy cannot collide with it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Orientation {
    /// Comma-joined names of the active loadouts, or `none`. Empty means unknown and seeds nothing.
    pub loadouts_display: String,
}

/// Everything that survived the policy gate.
///
/// Vars and attachments are policy-gated. Packages and lifecycle hooks pass through unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Composition {
    vars: Vec<SessionVar>,
    attachments: Vec<SessionAttachment>,
    packages: Vec<ProvenancedPackage>,
    lifecycle_hooks: Vec<ProvenancedHook>,
    /// First-prompt orientation facts. Only the client sets them, through
    /// [`Self::extend_from_wire`].
    orientation: Orientation,
}

impl Composition {
    /// The first-prompt orientation facts the client contributed.
    #[must_use]
    pub fn orientation(&self) -> &Orientation {
        &self.orientation
    }

    /// The vars that survived the policy gate, each paired with its
    /// source.
    #[must_use]
    pub fn vars(&self) -> &[SessionVar] {
        &self.vars
    }

    /// The attachments that survived the policy gate, each paired with its
    /// source. Multi-file attachments appear as one [`SessionAttachment`] per
    /// matched file.
    #[must_use]
    pub fn attachments(&self) -> &[SessionAttachment] {
        &self.attachments
    }

    /// The packages contributed to the session, each paired with its
    /// source. Pass-through; no policy gate.
    #[must_use]
    pub fn packages(&self) -> &[ProvenancedPackage] {
        &self.packages
    }

    /// The lifecycle hooks of the session, each paired with its source, in setup order.
    ///
    /// The project's hooks come first, then each loadout's in selection order, so a project sets up
    /// before any personal hook runs. This holds because the daemon builds its own contribution
    /// first and appends the client's through [`extend_from_wire`](Self::extend_from_wire).
    /// `on_activate` and `on_attach` run in this order.
    /// [`lifecycle_hooks_teardown`](Self::lifecycle_hooks_teardown) is the reverse.
    #[must_use]
    pub fn lifecycle_hooks(&self) -> &[ProvenancedHook] {
        &self.lifecycle_hooks
    }

    /// The lifecycle hooks in teardown order, the reverse of
    /// [`lifecycle_hooks`](Self::lifecycle_hooks). `on_detach` and `on_destroy` run in this order.
    pub fn lifecycle_hooks_teardown(&self) -> impl DoubleEndedIterator<Item = &ProvenancedHook> {
        self.lifecycle_hooks.iter().rev()
    }

    /// Consume the [`Composition`] and return the underlying vectors
    /// for moving into downstream layers.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        Vec<SessionVar>,
        Vec<SessionAttachment>,
        Vec<ProvenancedPackage>,
        Vec<ProvenancedHook>,
    ) {
        (
            self.vars,
            self.attachments,
            self.packages,
            self.lifecycle_hooks,
        )
    }

    /// Append an already-gated wire contribution.
    ///
    /// Atomic: every conversion and conflict check runs before any mutation, so `self` is
    /// untouched on `Err`. Vars and attachments error on mismatched values or sources, packages
    /// dedupe by name, and hooks concatenate.
    ///
    /// # Errors
    ///
    /// A [`ComposeError`] when a wire item does not convert, or when an incoming var or attachment
    /// conflicts with one already in the composition.
    pub fn extend_from_wire(
        &mut self,
        wire: crate::wire::request::WireContribution,
    ) -> Result<(), ComposeError> {
        let incoming_hooks = wire
            .lifecycle_hooks
            .into_iter()
            .map(|wire_hook| {
                wire_hook
                    .try_into()
                    .map_err(|e| ComposeError::InvalidWireItem {
                        what: "lifecycle hook with no callbacks",
                        context: format!("{e}"),
                    })
            })
            .collect::<Result<Vec<ProvenancedHook>, _>>()?;
        let incoming_vars: Vec<SessionVar> = wire.vars.into_iter().map(SessionVar::from).collect();
        let incoming_attachments: Vec<SessionAttachment> = wire
            .attachments
            .into_iter()
            .map(SessionAttachment::from)
            .collect();
        let incoming_packages: Vec<ProvenancedPackage> = wire
            .requested_packages
            .into_iter()
            .map(Into::into)
            .collect();

        self.check_incoming_conflicts(&incoming_vars, &incoming_attachments)?;

        // The client is the sole source of orientation, so its value is installed rather than
        // merged.
        self.vars.extend(incoming_vars);
        self.attachments.extend(incoming_attachments);
        self.packages.extend(incoming_packages);
        dedupe_by_name(&mut self.packages, ProvenancedPackage::package);
        self.lifecycle_hooks.extend(incoming_hooks);
        self.orientation = wire.orientation.into();
        Ok(())
    }

    /// A composition of the packages and lifecycle hooks the daemon passes through without a
    /// gate, with packages deduplicated by name.
    #[must_use]
    pub fn from_daemon_passthrough(
        mut packages: Vec<ProvenancedPackage>,
        lifecycle_hooks: Vec<ProvenancedHook>,
    ) -> Self {
        dedupe_by_name(&mut packages, ProvenancedPackage::package);
        Self {
            vars: Vec::new(),
            attachments: Vec::new(),
            packages,
            lifecycle_hooks,
            orientation: Orientation::default(),
        }
    }

    /// Append already-gated vars and attachments. Atomic: `self` is untouched on `Err`.
    ///
    /// # Errors
    ///
    /// A [`ComposeError`] when an incoming var or attachment conflicts with one already in the
    /// composition.
    pub fn extend_with(
        &mut self,
        vars: Vec<SessionVar>,
        attachments: Vec<SessionAttachment>,
    ) -> Result<(), ComposeError> {
        self.check_incoming_conflicts(&vars, &attachments)?;
        self.vars.extend(vars);
        self.attachments.extend(attachments);
        Ok(())
    }

    fn check_incoming_conflicts(
        &self,
        incoming_vars: &[SessionVar],
        incoming_attachments: &[SessionAttachment],
    ) -> Result<(), ComposeError> {
        check_var_mismatches(
            self.vars.iter().chain(incoming_vars.iter()),
            |v| v.var().name(),
            |v| v.var().value(),
        )?;
        check_attachment_mismatches(
            self.attachments.iter().chain(incoming_attachments.iter()),
            |p| p.attachment().destination(),
            |p| p.attachment().host_path().as_str(),
        )?;
        check_attachment_prefix_collisions(
            self.attachments.iter().chain(incoming_attachments.iter()),
            |p| p.attachment().destination(),
        )?;
        Ok(())
    }
}

/// Reconstruct a [`Composition`] from a persisted
/// [`WireComposition`](crate::wire::request::WireComposition) snapshot. Fails only on a lifecycle
/// hook with no callbacks.
impl TryFrom<crate::wire::request::WireComposition> for Composition {
    type Error = ComposeError;

    fn try_from(wire: crate::wire::request::WireComposition) -> Result<Self, Self::Error> {
        let hooks: Vec<ProvenancedHook> = wire
            .lifecycle_hooks
            .into_iter()
            .map(|h| {
                h.try_into().map_err(|e| ComposeError::InvalidWireItem {
                    what: "lifecycle hook with no callbacks",
                    context: format!("{e}"),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            vars: wire.vars.into_iter().map(Into::into).collect(),
            attachments: wire.attachments.into_iter().map(Into::into).collect(),
            packages: wire.packages.into_iter().map(Into::into).collect(),
            lifecycle_hooks: hooks,
            orientation: wire.orientation.into(),
        })
    }
}

/// Options for the compose pipeline. The default does not follow symlinks, because a symlink in a
/// dotfile tree may point outside the attachment source.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct ComposeOptions {
    /// If `true`, [`FileSet::resolve`](crate::core::primitives::FileSet::resolve)
    /// follows symlinks while walking attachment sources. Off by default.
    pub follow_symlinks: bool,
}

impl ComposeOptions {
    /// Owned-builder setter for [`Self::follow_symlinks`].
    #[must_use]
    pub fn with_follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }
}

/// The `HOME` fallback for the `~` prefix and the directory the user's loadouts were read from.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct AttachmentAnchors<'a> {
    /// `HOME` for the `~` / `~/…` prefix, when the session's vars don't
    /// carry one. Explicit `$HOME` references stay strict.
    pub home: Option<&'a str>,
    /// Where the user's loadout files were read from. `None` on the daemon-response path, so no
    /// attachment in the batch can resolve `$LOADOUT_ROOT`.
    pub loadouts_dir: Option<&'a paths::HostAbsPath>,
}

impl<'a> AttachmentAnchors<'a> {
    #[must_use]
    pub fn home(home: Option<&'a str>) -> Self {
        Self {
            home,
            loadouts_dir: None,
        }
    }

    #[must_use]
    pub fn with_loadouts_dir(mut self, loadouts_dir: Option<&'a paths::HostAbsPath>) -> Self {
        self.loadouts_dir = loadouts_dir;
        self
    }

    /// The directory `$LOADOUT_ROOT` resolves to for an attachment declared by `provenance`: its own
    /// loadout's, or `None` for an attachment no loadout declared.
    fn loadout_root(self, provenance: &Source) -> Option<paths::HostAbsPath> {
        self.loadouts_dir.and_then(|d| provenance.loadout_dir(d))
    }
}

/// Ask `hooks` to decide the vars in `view` that the policy left undecided.
///
/// # Errors
///
/// [`ComposeError::Aborted`] when the hook aborts, and a [`ComposeError`] when the hook returns a
/// different number of decisions than `view` has items.
pub fn prompt_var_hook(
    hooks: &dyn PolicyHooks,
    policy: VarsPolicy,
    view: &[Unapproved<'_, str>],
) -> Result<(Vec<ItemDecision>, VarsPolicy), ComposeError> {
    match hooks.on_var_unapproved(policy.clone(), view) {
        HookResult::Abort => Err(ComposeError::Aborted),
        HookResult::Decided {
            decisions,
            updated_policy,
        } => {
            if decisions.len() != view.len() {
                return Err(ComposeError::hook_decision_count_mismatch(
                    HookDomain::Var,
                    view.len(),
                    decisions.len(),
                ));
            }
            Ok((decisions, updated_policy.unwrap_or(policy)))
        }
    }
}

/// Ask `hooks` to decide the attachments in `view` that the policy left undecided.
///
/// The returned `bool` is true when the hook installed an `updated_policy`.
///
/// # Errors
///
/// [`ComposeError::Aborted`] when the hook aborts, and a [`ComposeError`] when the hook returns a
/// different number of decisions than `view` has items.
pub fn prompt_attachment_hook(
    hooks: &dyn PolicyHooks,
    policy: AttachmentsPolicy,
    view: &[Unapproved<'_, camino::Utf8Path>],
) -> Result<(Vec<ItemDecision>, AttachmentsPolicy, bool), ComposeError> {
    match hooks.on_attachment_unapproved(policy.clone(), view) {
        HookResult::Abort => Err(ComposeError::Aborted),
        HookResult::Decided {
            decisions,
            updated_policy,
        } => {
            if decisions.len() != view.len() {
                return Err(ComposeError::hook_decision_count_mismatch(
                    HookDomain::Attachment,
                    view.len(),
                    decisions.len(),
                ));
            }
            let (policy, updated) = match updated_policy {
                Some(new) => (new, true),
                None => (policy, false),
            };
            Ok((decisions, policy, updated))
        }
    }
}

/// Ask `hooks` to decide the lifecycle hooks in `view` that the policy left undecided.
///
/// One decision per project, not per script.
///
/// # Errors
///
/// [`ComposeError::Aborted`] when the hook aborts, and a [`ComposeError`] when the hook returns a
/// different number of decisions than `view` has items.
pub fn prompt_hook_hook(
    hooks: &dyn PolicyHooks,
    policy: crate::core::policy::HooksPolicy,
    view: &[Unapproved<'_, camino::Utf8Path>],
) -> Result<(Vec<ItemDecision>, crate::core::policy::HooksPolicy), ComposeError> {
    match hooks.on_hook_unapproved(policy.clone(), view) {
        HookResult::Abort => Err(ComposeError::Aborted),
        HookResult::Decided {
            decisions,
            updated_policy,
        } => {
            if decisions.len() != view.len() {
                return Err(ComposeError::hook_decision_count_mismatch(
                    HookDomain::Hook,
                    view.len(),
                    decisions.len(),
                ));
            }
            Ok((decisions, updated_policy.unwrap_or(policy)))
        }
    }
}

pub(crate) fn apply_decision<T>(
    decision: Decision<T>,
    allowed: &mut Vec<T>,
    name_of: impl Fn(&T) -> String,
    source_of: impl Fn(T) -> Source,
) -> Result<(), ComposeError> {
    match decision {
        Decision::Allowed(t) => allowed.push(t),
        Decision::Ignored => {}
        Decision::Denied(t) => {
            let what = name_of(&t);
            return Err(ComposeError::Denied {
                what,
                from: source_of(t),
            });
        }
    }
    Ok(())
}

/// The value-free half of [`Decision`], for a caller that must not read a value before the policy
/// has spoken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameVerdict {
    /// The policy permits this name.
    Allowed,
    /// Drop it silently.
    Ignored,
}

struct NameItem<'a> {
    source: &'a Source,
}

impl Provenanced for NameItem<'_> {
    fn source(&self) -> &Source {
        self.source
    }
}

/// Run the policy gate over `(name, source)` pairs and return one [`NameVerdict`] per input, in
/// order, with the policy as the hook may have amended it.
///
/// [`gate_vars`] adds the value plumbing. Callers that must decide before reading a value call
/// this directly, because a task's `env_vars` are read from the invoking user's shell and reading
/// an unapproved one defeats the gate.
///
/// `hooks` is `None` for user-only composition, where every item must auto-decide.
///
/// # Errors
///
/// - [`ComposeError::Denied`] when a `deny` rule matches. The first denial ends the batch before
///   any hook runs.
/// - [`ComposeError::HookRequired`] when an item needed approval and there was no hook.
/// - [`ComposeError::Aborted`] when the hook cancelled.
/// - [`ComposeError::HookContract`] when the hook returned the wrong number of decisions, or
///   answered `UseRule` for an item the policy still cannot decide.
pub fn gate_names(
    items: &[(&str, &Source)],
    mut policy: VarsPolicy,
    hooks: Option<&dyn PolicyHooks>,
) -> Result<(Vec<NameVerdict>, VarsPolicy), ComposeError> {
    // A denial ends the batch where it is found, before any hook runs, so an operator who has
    // forbidden a name is not prompted about its neighbours first.
    let denied = |name: &str, source: &Source| ComposeError::Denied {
        what: name.to_owned(),
        from: source.clone(),
    };
    let verdict_of = |d: &Decision<NameItem<'_>>| match d {
        Decision::Allowed(_) => Some(NameVerdict::Allowed),
        Decision::Ignored => Some(NameVerdict::Ignored),
        Decision::Denied(_) => None,
    };

    // An undecided item is seeded `Ignored` and queued, and the apply step overwrites it. The
    // placeholder fails closed: an unwritten one drops the name.
    let mut verdicts: Vec<NameVerdict> = Vec::with_capacity(items.len());
    let mut unapproved: Vec<usize> = Vec::new();
    for (i, (name, source)) in items.iter().enumerate() {
        match policy.check(name, NameItem { source }) {
            CheckOutcome::Decided(d) => match verdict_of(&d) {
                Some(v) => verdicts.push(v),
                None => return Err(denied(name, source)),
            },
            CheckOutcome::NeedsApproval(_) => {
                unapproved.push(i);
                verdicts.push(NameVerdict::Ignored);
            }
        }
    }

    if !unapproved.is_empty() {
        let Some(hooks) = hooks else {
            let i = unapproved[0];
            return Err(ComposeError::HookRequired {
                what: items[i].0.to_owned(),
                from: items[i].1.clone(),
            });
        };
        let view: Vec<Unapproved<'_, str>> = unapproved
            .iter()
            .map(|&i| Unapproved {
                item: items[i].0,
                source: items[i].1,
            })
            .collect();
        let (decisions, new_policy) = prompt_var_hook(hooks, policy, &view)?;
        policy = new_policy;
        for (&i, decision) in unapproved.iter().zip(decisions) {
            let (name, source) = items[i];
            verdicts[i] = match decision {
                ItemDecision::AllowOnce => NameVerdict::Allowed,
                ItemDecision::IgnoreOnce => NameVerdict::Ignored,
                ItemDecision::UseRule => match policy.check(name, NameItem { source }) {
                    CheckOutcome::Decided(d) => match verdict_of(&d) {
                        Some(v) => v,
                        None => return Err(denied(name, source)),
                    },
                    CheckOutcome::NeedsApproval(_) => {
                        return Err(ComposeError::use_rule_undecided(
                            HookDomain::Var,
                            format!("variable `{name}`"),
                        ));
                    }
                },
            };
        }
    }

    Ok((verdicts, policy))
}

pub(crate) fn gate_vars(
    items: Vec<ProvenancedVar>,
    policy: VarsPolicy,
    hooks: Option<&dyn PolicyHooks>,
) -> Result<(Vec<SessionVar>, VarsPolicy), ComposeError> {
    // Vars that don't pull from the user's environment (literals, or `inherit-with-default` that
    // fell back to the default) carry no user data, so they skip the gate.
    let gated: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, pv)| pv.var().carries_user_data())
        .map(|(i, _)| i)
        .collect();

    let (verdicts, policy) = {
        let pairs: Vec<(&str, &Source)> = gated
            .iter()
            .map(|&i| (items[i].var().name(), items[i].source()))
            .collect();
        gate_names(&pairs, policy, hooks)?
    };

    let mut verdict_at: Vec<Option<NameVerdict>> = vec![None; items.len()];
    for (&i, v) in gated.iter().zip(verdicts) {
        verdict_at[i] = Some(v);
    }

    // Walked in input order so an ungated literal does not jump ahead of a gated var declared
    // before it.
    let mut allowed: Vec<ProvenancedVar> = Vec::with_capacity(items.len());
    for (pv, verdict) in items.into_iter().zip(&verdict_at) {
        match verdict {
            None | Some(NameVerdict::Allowed) => allowed.push(pv),
            Some(NameVerdict::Ignored) => {}
        }
    }

    Ok((
        allowed
            .into_iter()
            .map(SessionVar::from_provenanced)
            .collect(),
        policy,
    ))
}

/// Expand every attachment's raw source string against `gated_vars` into a `FileSet` source.
///
/// Fails on the first [`ExpandError`](crate::core::expansion::ExpandError), because a partial
/// expansion would let attachments reach the walker with unexpanded references, which silently match
/// wrong paths. `$LOADOUT_ROOT` expands against the attachment's own loadout directory (see
/// [`AttachmentAnchors::loadout_root`]). An attachment from a non-loadout source has none, so the reference
/// is an error. An attachment's own `follow_symlinks` wins over `default_follow_symlinks`.
///
/// # Errors
///
/// A [`ComposeError`] for the first attachment source that does not expand.
pub fn expand_attachment_sources(
    attachments: Vec<ProvenancedAttachment>,
    gated_vars: &[SessionVar],
    anchors: AttachmentAnchors<'_>,
    default_follow_symlinks: bool,
) -> Result<Vec<ExpandedProvenancedAttachment>, ComposeError> {
    attachments
        .into_iter()
        .map(|pp| {
            let (attachment, provenance, follow_override) = pp.into_parts();
            let loadout_root = anchors.loadout_root(&provenance);
            let project_root = match &provenance {
                Source::Project { path } => Some(path.as_str()),
                _ => None,
            };
            let pattern_anchors = crate::core::expansion::Anchors::home(anchors.home)
                .with_loadout_root(loadout_root.as_ref().map(paths::HostAbsPath::as_str))
                .with_project_root(project_root);
            let (source, plain_directory) = crate::core::expansion::expand_source_with_plain_dir(
                attachment.source(),
                gated_vars,
                pattern_anchors,
            )?;
            let follow_symlinks = follow_override.unwrap_or(default_follow_symlinks);
            Ok(ExpandedProvenancedAttachment {
                source,
                dest: attachment.dest().clone(),
                provenance,
                follow_symlinks,
                plain_directory,
            })
        })
        .collect()
}

pub(crate) fn gate_attachments(
    items: Vec<ProvenancedAttachment>,
    mut policy: AttachmentsPolicy,
    hooks: Option<&dyn PolicyHooks>,
    options: ComposeOptions,
    gated_vars: &[SessionVar],
    anchors: AttachmentAnchors<'_>,
) -> Result<(Vec<SessionAttachment>, AttachmentsPolicy), ComposeError> {
    let name_of = |pf: &AttachmentFile| pf.user_facing().as_str().to_owned();
    let source_of = |pf: AttachmentFile| pf.provenance;

    // `policy` stays in raw `~/` and `$VAR` form because it goes to the hook and back to the
    // caller. `expanded` is the var-expanded copy that `check` matches against the absolute paths
    // the walker yields, and is re-derived when the hook updates the policy.
    //
    // The policy is expanded before any filesystem work so a malformed pattern fails before a
    // costly walk.
    let mut expanded = policy.expand_with(gated_vars, anchors.home)?;

    let expanded_attachments =
        expand_attachment_sources(items, gated_vars, anchors, options.follow_symlinks)?;
    let files = enumerate_attachment_files(expanded_attachments)?;

    let mut allowed: Vec<AttachmentFile> = Vec::new();
    let mut unapproved: Vec<AttachmentFile> = Vec::new();
    for pf in files {
        let link = pf
            .link_path
            .as_ref()
            .map(|p| p.as_utf8_path().to_path_buf());
        let target = pf.target_path.as_utf8_path().to_path_buf();
        match expanded.check(link.as_deref(), &target, pf) {
            CheckOutcome::Decided(d) => apply_decision(d, &mut allowed, name_of, source_of)?,
            CheckOutcome::NeedsApproval(pf) => unapproved.push(pf),
        }
    }
    if !unapproved.is_empty() {
        let Some(hooks) = hooks else {
            let pf = unapproved.into_iter().next().expect("non-empty");
            let what = name_of(&pf);
            return Err(ComposeError::HookRequired {
                what,
                from: source_of(pf),
            });
        };
        let view: Vec<Unapproved<'_, camino::Utf8Path>> = unapproved
            .iter()
            .map(|pf| Unapproved {
                item: pf.user_facing().as_utf8_path(),
                source: &pf.provenance,
            })
            .collect();
        let (decisions, new_policy, policy_updated) = prompt_attachment_hook(hooks, policy, &view)?;
        policy = new_policy;
        if policy_updated {
            expanded = policy.expand_with(gated_vars, anchors.home)?;
        }
        for (pf, decision) in unapproved.into_iter().zip(decisions) {
            match decision {
                ItemDecision::AllowOnce => allowed.push(pf),
                ItemDecision::IgnoreOnce => {}
                ItemDecision::UseRule => {
                    let link = pf
                        .link_path
                        .as_ref()
                        .map(|p| p.as_utf8_path().to_path_buf());
                    let target = pf.target_path.as_utf8_path().to_path_buf();
                    match expanded.check(link.as_deref(), &target, pf) {
                        CheckOutcome::Decided(d) => {
                            apply_decision(d, &mut allowed, name_of, source_of)?;
                        }
                        CheckOutcome::NeedsApproval(pf) => {
                            return Err(ComposeError::use_rule_undecided(
                                HookDomain::Attachment,
                                format!("source path `{}`", pf.user_facing()),
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok((
        allowed
            .into_iter()
            .map(|pf| SessionAttachment {
                // `host_path` is the canonical target, where the content lives. `dest` follows the
                // user-facing path (the link if distinct) relative to the walk root.
                attachment: ResolvedAttachment::new(pf.target_path, pf.dest),
                source: pf.provenance,
            })
            .collect(),
        policy,
    ))
}

/// Compose a populated [`Contribution`] into a [`Composition`] by applying the policy, any hook
/// prompts and attachment expansion.
///
/// `anchors` carries the `HOME` fallback and the loadouts directory for `$LOADOUT_ROOT`. Only the
/// client composes loadouts, so the daemon side leaves the directory unset.
///
/// # Errors
///
/// A [`ComposeError`] when a hook aborts or answers wrongly, when a source does not expand, when an
/// attachment walk fails, or when two contributions conflict.
pub fn compose_contribution(
    contribution: Contribution,
    expansion_vars: &[SessionVar],
    policy: UserPolicy,
    hooks: Option<&dyn PolicyHooks>,
    options: ComposeOptions,
    anchors: AttachmentAnchors<'_>,
) -> Result<(Composition, UserPolicy), ComposeError> {
    let Contribution {
        vars,
        attachments,
        packages,
        lifecycle_hooks,
    } = contribution;
    // The hooks policy passes through: a loadout's hooks are the user's own files. Only
    // project-declared hooks face the gate, on the daemon-response path in `client::handler`.
    let (vars_policy, attachments_policy, hooks_policy) = policy.into_parts();
    let (gated_vars, vars_policy) = gate_vars(vars, vars_policy, hooks)?;
    // Conflict detection runs post-gate so the `ignore` policy can drop contributors before they
    // are compared.
    check_var_mismatches(gated_vars.iter(), |v| v.var().name(), |v| v.var().value())?;
    // Explicit `$VAR` references need a `SessionVar`, with no env fallback. The exceptions come
    // from `anchors`: `~/...` falls back to `home` when no `HOME` var is declared, and
    // `$LOADOUT_ROOT` resolves under `loadouts_dir`.
    //
    // `expansion_vars` are pre-gated vars from an outer scope (the client's wire contribution as
    // seen by the daemon). They precede the locally gated vars in the lookup so the user-side
    // declaration wins on conflict.
    let combined_for_lookup: Vec<SessionVar> = expansion_vars
        .iter()
        .cloned()
        .chain(gated_vars.iter().cloned())
        .collect();
    let (gated_attachments, attachments_policy) = gate_attachments(
        attachments,
        attachments_policy,
        hooks,
        options,
        &combined_for_lookup,
        anchors,
    )?;
    check_attachment_mismatches(
        gated_attachments.iter(),
        |p| p.attachment().destination(),
        |p| p.attachment().host_path().as_str(),
    )?;
    check_attachment_prefix_collisions(gated_attachments.iter(), |p| p.attachment().destination())?;
    let final_policy = UserPolicy::empty()
        .with_vars(vars_policy)
        .with_attachments(attachments_policy)
        .with_hooks(hooks_policy);
    let composition = Composition {
        vars: gated_vars,
        attachments: gated_attachments,
        packages,
        lifecycle_hooks,
        // Orientation is control-plane data the caller attaches outside the gate (see
        // `UserComposer::with_orientation`).
        orientation: Orientation::default(),
    };
    Ok((composition, final_policy))
}

/// Daemon-collected items in wire shape, plus the stash keyed by [`PendingId`] that
/// `boxes::daemon::composer::resume_from_verdict` uses to rehydrate provenance.
#[derive(Debug, Clone, Default)]
pub struct PendingTransform {
    pub wire: WirePending,
    pub pending_vars: BTreeMap<PendingId, ProvenancedVar>,
    pub pending_attachments: BTreeMap<PendingId, ProvenancedAttachment>,
    pub pending_hooks: BTreeMap<PendingId, ProvenancedHook>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WirePending {
    pub vars: Vec<WirePendingVar>,
    pub attachments: Vec<WirePendingAttachment>,
    pub lifecycle_hooks: Vec<WirePendingHook>,
}

/// Convert daemon-collected vars, attachments, and lifecycle hooks into their wire pending shape plus
/// a per-item [`PendingId`] stash. Pure: no policy consulted, no env touched.
///
/// Ids are assigned by position within each domain.
///
/// # Panics
///
/// Panics when a domain holds more than `u32::MAX` items.
#[must_use]
pub fn contribution_to_pending(
    vars: Vec<ProvenancedVar>,
    attachments: Vec<ProvenancedAttachment>,
    lifecycle_hooks: Vec<ProvenancedHook>,
) -> PendingTransform {
    let mut pending_vars: BTreeMap<PendingId, ProvenancedVar> = BTreeMap::new();
    let mut wire_vars: Vec<WirePendingVar> = Vec::with_capacity(vars.len());
    for (i, pv) in vars.into_iter().enumerate() {
        let id = PendingId::new(u32::try_from(i).expect("pending var index fits in u32"));
        // Ship the original spec, not the resolved value: the client must resolve an inherited var
        // against the user's env, never the daemon's, whose value for it is a discarded
        // placeholder. The client recomputes `carries_user_data`, so the shipped bit is advisory.
        let carries_user_data = pv.var().carries_user_data();
        wire_vars.push(WirePendingVar {
            id,
            name: pv.var().name().to_string(),
            spec: pv.var().spec().clone().into(),
            source: pv.source().clone().into(),
            carries_user_data,
        });
        pending_vars.insert(id, pv);
    }

    let mut pending_attachments: BTreeMap<PendingId, ProvenancedAttachment> = BTreeMap::new();
    let mut wire_attachments: Vec<WirePendingAttachment> = Vec::with_capacity(attachments.len());
    for (i, pp) in attachments.into_iter().enumerate() {
        let id = PendingId::new(u32::try_from(i).expect("pending attachment index fits in u32"));
        wire_attachments.push(WirePendingAttachment {
            id,
            source_pattern: pp.attachment().source().to_string(),
            destination: pp.attachment().dest().as_sandbox_path().clone(),
            description: None,
            source: pp.source().clone().into(),
        });
        pending_attachments.insert(id, pp);
    }

    // Hooks are stashed by id like vars and attachments so the daemon can drop the ones the client
    // refuses.
    let mut pending_hooks: BTreeMap<PendingId, ProvenancedHook> = BTreeMap::new();
    let mut wire_hooks: Vec<WirePendingHook> = Vec::with_capacity(lifecycle_hooks.len());
    for (i, ph) in lifecycle_hooks.into_iter().enumerate() {
        let id = PendingId::new(u32::try_from(i).expect("pending hook index fits in u32"));
        wire_hooks.push(WirePendingHook {
            id,
            hook: ph.hook().clone().into(),
            source: ph.source().clone().into(),
        });
        pending_hooks.insert(id, ph);
    }

    PendingTransform {
        wire: WirePending {
            vars: wire_vars,
            attachments: wire_attachments,
            lifecycle_hooks: wire_hooks,
        },
        pending_vars,
        pending_attachments,
        pending_hooks,
    }
}

#[cfg(test)]
mod tests;
