//! Application-supplied callbacks for items the policy could not decide.

use crate::core::decision::ItemDecision;
use crate::core::policy::{AttachmentsPolicy, HooksPolicy, VarsPolicy};
use crate::core::source::Source;

/// One item the policy could not decide, borrowed from the gate loop for the hook call.
#[derive(Clone, Debug)]
pub struct Unapproved<'a, T: ?Sized> {
    pub(crate) item: &'a T,
    pub(crate) source: &'a Source,
}

impl<'a, T: ?Sized> Unapproved<'a, T> {
    /// Borrows an item and its source.
    #[must_use]
    pub fn new(item: &'a T, source: &'a Source) -> Self {
        Self { item, source }
    }

    /// The item the policy could not decide on.
    #[must_use]
    pub fn item(&self) -> &'a T {
        self.item
    }

    /// The [`Source`] that contributed this item.
    #[must_use]
    pub fn source(&self) -> &'a Source {
        self.source
    }
}

/// The hook's response to the batch of unapproved items.
///
/// A hook cannot mutate the policy directly. It returns an updated copy in `updated_policy`,
/// which the gate installs before re-checking any `UseRule` decisions in the batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookResult<P> {
    /// Per-item decisions, indexed parallel to the input slice.
    Decided {
        decisions: Vec<ItemDecision>,
        updated_policy: Option<P>,
    },
    Abort,
}

impl<P> HookResult<P> {
    /// A [`Decided`](Self::Decided) result that leaves the policy unchanged.
    #[must_use]
    pub fn decided(decisions: Vec<ItemDecision>) -> Self {
        Self::Decided {
            decisions,
            updated_policy: None,
        }
    }

    /// A [`Decided`](Self::Decided) result that installs a new policy snapshot.
    #[must_use]
    pub fn decided_with_policy(decisions: Vec<ItemDecision>, updated_policy: P) -> Self {
        Self::Decided {
            decisions,
            updated_policy: Some(updated_policy),
        }
    }

    /// An [`Abort`](Self::Abort) result.
    #[must_use]
    pub fn abort() -> Self {
        Self::Abort
    }
}

/// Application-supplied hooks for items the policy could not decide.
///
/// A hook receives an owned copy of the domain policy and adds rules by returning a modified
/// snapshot in [`HookResult::Decided::updated_policy`].
///
/// # `~` in returned attachment policies
///
/// An attachment-policy rule with a leading `~` must be returned in `~`-form. The gate expands the
/// policy itself for matching, and the returned policy keeps the raw form so the caller can
/// persist it. Expanding `~` inside the hook produces wrong matches.
pub trait PolicyHooks {
    fn on_var_unapproved(
        &self,
        policy: VarsPolicy,
        items: &[Unapproved<'_, str>],
    ) -> HookResult<VarsPolicy>;

    fn on_attachment_unapproved(
        &self,
        policy: AttachmentsPolicy,
        items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<AttachmentsPolicy>;

    /// Decides whether a project's lifecycle hooks may run.
    ///
    /// Each item's value is a project root path, not a script, because a project's hooks are
    /// allowed or refused as a set. Approving grants arbitrary code execution inside the session.
    /// Added rules go in `~`-form, as for attachment policies.
    ///
    /// # Default
    ///
    /// Aborts, so an implementation that has not considered hooks cannot approve them by omission,
    /// and the activation stops with a visible error instead of composing a session without them.
    fn on_hook_unapproved(
        &self,
        _policy: HooksPolicy,
        _items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<HooksPolicy> {
        HookResult::Abort
    }
}
