//! Policy decision types: [`Decision`], [`CheckOutcome`] and [`ItemDecision`].

/// The final verdict on a single item.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Decision<T> {
    Allowed(T),
    /// Matched an `ignore` rule, so the caller drops the item.
    Ignored,
    /// Session construction aborts. The item is carried so the error can name it.
    Denied(T),
}

/// The outcome of a single policy `check`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CheckOutcome<T> {
    Decided(Decision<T>),
    /// No rule matched, so the item goes to a [`PolicyHooks`](crate::core::hooks::PolicyHooks)
    /// callback.
    NeedsApproval(T),
}

/// The decision a [`PolicyHooks`](crate::core::hooks::PolicyHooks) callback returns for one
/// unapproved item, in the order the items were given.
///
/// There is no per-item deny. Denying any item aborts the composition, so use
/// [`HookResult::Abort`](crate::core::hooks::HookResult::Abort).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItemDecision {
    AllowOnce,
    /// Drops the item for the current composition only, like an `ignore` match.
    IgnoreOnce,
    /// Re-check against the (possibly mutated) policy.
    UseRule,
}
