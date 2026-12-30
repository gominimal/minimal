pub use boxtypes::core::{
    bep, compose, decision, enumerate, expansion, hooks, lifecyclehook, loadout, policy,
    primitives, services, source,
};

pub mod baseline;
pub mod dns_name;
pub mod egress;
pub mod loopback;
pub mod record;
pub mod switch_request;
pub mod zone_answer;

#[cfg(test)]
mod tests {
    use std::any::TypeId;

    #[test]
    fn composition_types_keep_their_old_names() {
        let pairs = [
            (
                TypeId::of::<crate::core::compose::Composition>(),
                TypeId::of::<boxtypes::core::compose::Composition>(),
            ),
            (
                TypeId::of::<crate::core::decision::Decision<()>>(),
                TypeId::of::<boxtypes::core::decision::Decision<()>>(),
            ),
            (
                TypeId::of::<crate::core::enumerate::AttachmentFile>(),
                TypeId::of::<boxtypes::core::enumerate::AttachmentFile>(),
            ),
            (
                TypeId::of::<crate::core::expansion::ExpandError>(),
                TypeId::of::<boxtypes::core::expansion::ExpandError>(),
            ),
            (
                TypeId::of::<crate::core::hooks::HookResult<()>>(),
                TypeId::of::<boxtypes::core::hooks::HookResult<()>>(),
            ),
            (
                TypeId::of::<crate::core::lifecyclehook::LifecycleHook>(),
                TypeId::of::<boxtypes::core::lifecyclehook::LifecycleHook>(),
            ),
            (
                TypeId::of::<crate::core::loadout::Loadout>(),
                TypeId::of::<boxtypes::core::loadout::Loadout>(),
            ),
            (
                TypeId::of::<crate::core::policy::UserPolicy>(),
                TypeId::of::<boxtypes::core::policy::UserPolicy>(),
            ),
            (
                TypeId::of::<crate::core::primitives::ResolvedVar>(),
                TypeId::of::<boxtypes::core::primitives::ResolvedVar>(),
            ),
            (
                TypeId::of::<crate::core::source::Source>(),
                TypeId::of::<boxtypes::core::source::Source>(),
            ),
            (
                TypeId::of::<crate::wire::errors::WireError>(),
                TypeId::of::<boxtypes::wire::errors::WireError>(),
            ),
            (
                TypeId::of::<crate::wire::policy::WireVarVerdict>(),
                TypeId::of::<boxtypes::wire::policy::WireVarVerdict>(),
            ),
            (
                TypeId::of::<crate::wire::primitives::WireSource>(),
                TypeId::of::<boxtypes::wire::primitives::WireSource>(),
            ),
            (
                TypeId::of::<crate::wire::request::WireContribution>(),
                TypeId::of::<boxtypes::wire::request::WireContribution>(),
            ),
        ];
        for (old, moved) in pairs {
            assert_eq!(old, moved);
        }
    }
}
