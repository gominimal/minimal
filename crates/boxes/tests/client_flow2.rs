//! Integration tests for turning a daemon [`ContributionResponse`] into a
//! [`ContributionVerdict`], through the crate's public surface only.
//!
//! [`ContributionVerdict`]: boxes::wire::request::ContributionVerdict

use std::collections::HashMap;

use boxes::SessionId;
use boxes::client::handler::handle_response;
use boxes::core::compose::{ComposeError, ComposeOptions, SessionVar};
use boxes::core::decision::ItemDecision;
use boxes::core::hooks::{HookResult, PolicyHooks, Unapproved};
use boxes::core::policy::{AttachmentsPolicy, UserPolicy, VarsPolicy};
use boxes::wire::policy::{WireAttachmentVerdict, WireVarVerdict};
use boxes::wire::primitives::{
    PendingId, WirePendingAttachment, WirePendingVar, WireResolvedVar, WireSessionVar, WireSource,
    WireVarSpec,
};
use boxes::wire::request::ContributionResponse;
use camino::Utf8Path;

fn session_id() -> SessionId {
    SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap()
}

fn project_source() -> WireSource {
    WireSource::Project {
        path: paths::HostPath::try_new("/repo").unwrap(),
    }
}

fn package_source(name: &str) -> WireSource {
    WireSource::Package {
        name: name.to_owned(),
    }
}

fn pinned_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Result<String, std::env::VarError> {
    let owned: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name: &str| {
        owned
            .get(name)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    }
}

fn fixture_tree<'a>(root: &Utf8Path, files: impl IntoIterator<Item = (&'a str, &'a str)>) {
    for (rel, body) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent.as_std_path()).unwrap();
        }
        std::fs::write(p.as_std_path(), body).unwrap();
    }
}

fn gated_var(name: &str, value: &str, loadout: &str) -> SessionVar {
    let wire = WireSessionVar {
        var: WireResolvedVar {
            name: name.to_owned(),
            value: value.to_owned(),
            carries_user_data: true,
        },
        source: WireSource::UserLoadout {
            name: loadout.to_owned(),
        },
    };
    wire.into()
}

struct PassThroughHooks;
impl PolicyHooks for PassThroughHooks {
    fn on_var_unapproved(
        &self,
        _: VarsPolicy,
        items: &[Unapproved<'_, str>],
    ) -> HookResult<VarsPolicy> {
        HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
    }
    fn on_attachment_unapproved(
        &self,
        _: AttachmentsPolicy,
        items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<AttachmentsPolicy> {
        HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
    }
}

struct AbortHooks;
impl PolicyHooks for AbortHooks {
    fn on_var_unapproved(
        &self,
        _: VarsPolicy,
        _: &[Unapproved<'_, str>],
    ) -> HookResult<VarsPolicy> {
        HookResult::abort()
    }
    fn on_attachment_unapproved(
        &self,
        _: AttachmentsPolicy,
        _: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<AttachmentsPolicy> {
        HookResult::abort()
    }
}

struct PanicHooks;
impl PolicyHooks for PanicHooks {
    fn on_var_unapproved(
        &self,
        _: VarsPolicy,
        _: &[Unapproved<'_, str>],
    ) -> HookResult<VarsPolicy> {
        panic!("var hook should not have been invoked")
    }
    fn on_attachment_unapproved(
        &self,
        _: AttachmentsPolicy,
        _: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<AttachmentsPolicy> {
        panic!("attachment hook should not have been invoked")
    }
    // The trait's fail-closed default aborts, which a test asserting "no prompt happened" could
    // not tell apart from a policy that decided on its own.
    fn on_hook_unapproved(
        &self,
        _: boxes::core::policy::HooksPolicy,
        _: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<boxes::core::policy::HooksPolicy> {
        panic!("lifecycle-hook prompt should not have been invoked")
    }
}

fn empty_response() -> ContributionResponse {
    ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![],
        lifecycle_hooks: vec![],
    }
}

#[test]
fn empty_response_produces_empty_verdict() {
    let (verdict, _) = handle_response(
        empty_response(),
        &[],
        UserPolicy::empty(),
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert_eq!(verdict.session_id, session_id());
    assert!(
        verdict.vars.is_empty(),
        "expected empty, got {:?}",
        verdict.vars
    );
    assert!(
        verdict.attachments.is_empty(),
        "expected empty, got {:?}",
        verdict.attachments
    );
}

#[test]
fn specified_var_allow_listed_is_approved() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "EDITOR".into(),
            spec: WireVarSpec::Specified { value: "hx".into() },
            source: package_source("helix"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let vars_policy = VarsPolicy::empty().try_with_allow(["EDITOR"]).unwrap();
    let policy = UserPolicy::empty().with_vars(vars_policy);

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert_eq!(verdict.vars.len(), 1);
    match &verdict.vars[0] {
        WireVarVerdict::Approved { id, value } => {
            assert_eq!(*id, PendingId::new(1));
            assert_eq!(value.name, "EDITOR");
            assert_eq!(value.value, "hx");
        }
        other => panic!("expected Approved, got: {other:?}"),
    }
}

#[test]
fn inherit_var_resolves_against_env() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "LANG".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("locales"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let policy =
        UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_allow(["LANG"]).unwrap());
    let env = pinned_env(&[("LANG", "sjn_IV")]);

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &env,
    )
    .unwrap();
    match &verdict.vars[0] {
        WireVarVerdict::Approved { value, .. } => assert_eq!(value.value, "sjn_IV"),
        other => panic!("expected Approved, got: {other:?}"),
    }
}

#[test]
fn inherit_with_default_falls_back() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "LANG".into(),
            spec: WireVarSpec::InheritWithDefault {
                default: "sjn_IV".into(),
            },
            source: package_source("locales"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let policy =
        UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_allow(["LANG"]).unwrap());

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    match &verdict.vars[0] {
        WireVarVerdict::Approved { value, .. } => assert_eq!(value.value, "sjn_IV"),
        other => panic!("expected Approved, got: {other:?}"),
    }
}

#[test]
fn inherit_var_missing_env_errors() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "MUST_BE_SET".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("strict"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let err = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap_err();
    assert!(
        matches!(err, ComposeError::VarResolution { ref name, .. } if name == "MUST_BE_SET"),
        "got: {err:?}",
    );
}

#[test]
fn policy_deny_per_item() {
    // `Inherit` so the resolved vars carry user data. The policy gate skips a `Specified` literal,
    // which would auto-approve.
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![
            WirePendingVar {
                id: PendingId::new(1),
                name: "AWS_KEY".into(),
                spec: WireVarSpec::Inherit,
                source: package_source("evil"),
                carries_user_data: false,
            },
            WirePendingVar {
                id: PendingId::new(2),
                name: "EDITOR".into(),
                spec: WireVarSpec::Inherit,
                source: package_source("helix"),
                carries_user_data: false,
            },
        ],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let vars_policy = VarsPolicy::empty()
        .try_with_deny(["AWS_*"])
        .unwrap()
        .try_with_allow(["EDITOR"])
        .unwrap();
    let policy = UserPolicy::empty().with_vars(vars_policy);

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[("AWS_KEY", "leaked"), ("EDITOR", "hx")]),
    )
    .unwrap();

    let by_id: HashMap<u32, &WireVarVerdict> = verdict
        .vars
        .iter()
        .map(|v| (verdict_var_id(v), v))
        .collect();
    assert!(matches!(by_id.get(&1), Some(WireVarVerdict::Denied { .. })));
    assert!(matches!(
        by_id.get(&2),
        Some(WireVarVerdict::Approved { .. })
    ));
}

#[test]
fn policy_ignore_per_item() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "_TMP".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("noisy"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let vars_policy = VarsPolicy::empty().try_with_ignore(["_*"]).unwrap();
    let policy = UserPolicy::empty().with_vars(vars_policy);

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[("_TMP", "x")]),
    )
    .unwrap();
    assert!(matches!(verdict.vars[0], WireVarVerdict::Ignored { .. }));
}

#[test]
fn hook_approves_unapproved() {
    // `Inherit` so the var carries user data and reaches the hook.
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "MY_VAR".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("p"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let (verdict, _) = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &PassThroughHooks,
        ComposeOptions::default(),
        &pinned_env(&[("MY_VAR", "v")]),
    )
    .unwrap();
    assert!(matches!(verdict.vars[0], WireVarVerdict::Approved { .. }));
}

#[test]
fn hook_abort_propagates() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "MY_VAR".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("p"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let err = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &AbortHooks,
        ComposeOptions::default(),
        &pinned_env(&[("MY_VAR", "v")]),
    )
    .unwrap_err();
    assert!(matches!(err, ComposeError::Aborted), "got: {err:?}");
}

#[test]
fn attachment_source_uses_gated_vars() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("helix/themes/nord.toml", "# nord\n")]);

    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![WirePendingAttachment {
            id: PendingId::new(1),
            source_pattern: "$HELIX_CONFIG/themes/*.toml".into(),
            destination: paths::SandboxRelPath::try_new(".config/helix/themes").unwrap(),
            description: None,
            source: package_source("helix"),
        }],
        lifecycle_hooks: vec![],
    };
    let gated = vec![gated_var(
        "HELIX_CONFIG",
        root.join("helix").as_str(),
        "dev",
    )];
    let policy =
        UserPolicy::empty().with_attachments(AttachmentsPolicy::empty().with_allow(["/**/*.toml"]));

    let (verdict, _) = handle_response(
        response,
        &gated,
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert_eq!(verdict.attachments.len(), 1);
    match &verdict.attachments[0] {
        WireAttachmentVerdict::Approved { id, host_path, .. } => {
            assert_eq!(*id, PendingId::new(1));
            assert!(host_path.as_str().ends_with("helix/themes/nord.toml"));
        }
        other => panic!("expected Approved, got: {other:?}"),
    }
}

#[test]
fn attachment_source_uses_batch_approved_vars() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("helix/themes/nord.toml", "# nord\n")]);

    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "HELIX_CONFIG".into(),
            spec: WireVarSpec::Specified {
                value: root.join("helix").to_string(),
            },
            source: package_source("helix"),
            carries_user_data: false,
        }],
        attachments: vec![WirePendingAttachment {
            id: PendingId::new(2),
            source_pattern: "$HELIX_CONFIG/themes/*.toml".into(),
            destination: paths::SandboxRelPath::try_new(".config/helix/themes").unwrap(),
            description: None,
            source: package_source("helix"),
        }],
        lifecycle_hooks: vec![],
    };
    let policy = UserPolicy::empty()
        .with_vars(
            VarsPolicy::empty()
                .try_with_allow(["HELIX_CONFIG"])
                .unwrap(),
        )
        .with_attachments(AttachmentsPolicy::empty().with_allow(["/**/*.toml"]));

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert!(matches!(verdict.vars[0], WireVarVerdict::Approved { .. }));
    assert!(matches!(
        verdict.attachments[0],
        WireAttachmentVerdict::Approved { .. }
    ));
}

/// A `Specified` var skips the allow list, so `attachment_source_uses_batch_approved_vars` would stay
/// green if the allow check broke. An `Inherit` var forces the classifier to consult the policy.
#[test]
fn allow_rule_gates_env_derived_var() {
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "HELIX_CONFIG".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("helix"),
            carries_user_data: true,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let policy = UserPolicy::empty().with_vars(
        VarsPolicy::empty()
            .try_with_allow(["HELIX_CONFIG"])
            .unwrap(),
    );

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[("HELIX_CONFIG", "/etc/helix")]),
    )
    .unwrap();
    match &verdict.vars[0] {
        WireVarVerdict::Approved { value, .. } => {
            assert_eq!(value.name, "HELIX_CONFIG");
            assert_eq!(value.value, "/etc/helix");
            assert!(
                value.carries_user_data,
                "the resolved value came from env — provenance bit must survive",
            );
        }
        other => panic!("expected Approved via allow rule, got: {other:?}"),
    }
}

#[test]
fn multi_file_attachment_yields_per_file_verdicts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(
        root,
        [
            ("themes/nord.toml", "# nord\n"),
            ("themes/nord-light.toml", "# light\n"),
            ("themes/draft.toml.bak", "stale\n"),
        ],
    );

    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![WirePendingAttachment {
            id: PendingId::new(1),
            source_pattern: format!("{root}/themes/*"),
            destination: paths::SandboxRelPath::try_new(".config/helix/themes").unwrap(),
            description: None,
            source: project_source(),
        }],
        lifecycle_hooks: vec![],
    };
    let policy = UserPolicy::empty().with_attachments(
        AttachmentsPolicy::empty()
            .with_allow(["/**/*.toml"])
            .with_deny(["/**/*.bak"]),
    );

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();

    assert_eq!(verdict.attachments.len(), 3);
    let id = PendingId::new(1);
    for v in &verdict.attachments {
        assert_eq!(verdict_attachment_id(v), id);
    }
    let approved: Vec<&str> = verdict
        .attachments
        .iter()
        .filter_map(|v| match v {
            WireAttachmentVerdict::Approved { host_path, .. } => Some(host_path.as_str()),
            _ => None,
        })
        .collect();
    let denied: Vec<&str> = verdict
        .attachments
        .iter()
        .filter_map(|v| match v {
            WireAttachmentVerdict::Denied { host_path, .. } => Some(host_path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(approved.len(), 2);
    assert_eq!(denied.len(), 1);
    assert!(
        denied[0].ends_with("draft.toml.bak"),
        "expected .bak file in denied list, got: {denied:?}",
    );
}

fn hook_response(source: WireSource) -> ContributionResponse {
    use boxes::wire::primitives::{PendingId, WireHookScript, WireLifecycleHook, WirePendingHook};
    ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![],
        lifecycle_hooks: vec![WirePendingHook {
            id: PendingId::new(0),
            hook: WireLifecycleHook {
                on_activate: Some(WireHookScript::Inline {
                    body: "echo hi".into(),
                    timeout_secs: 60,
                }),
                ..Default::default()
            },
            source,
        }],
    }
}

/// Packages cannot declare hooks, so a package hook is denied without reaching the prompt.
#[test]
fn package_declared_hook_is_denied_without_prompting() {
    use boxes::wire::policy::WireHookVerdict;

    let (verdict, _) = handle_response(
        hook_response(package_source("helix")),
        &[],
        UserPolicy::empty(),
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert!(
        verdict.vars.is_empty(),
        "expected empty, got {:?}",
        verdict.vars
    );
    assert!(
        verdict.attachments.is_empty(),
        "expected empty, got {:?}",
        verdict.attachments
    );
    assert!(
        matches!(
            verdict.lifecycle_hooks.as_slice(),
            [WireHookVerdict::Denied { .. }]
        ),
        "got: {:?}",
        verdict.lifecycle_hooks,
    );
}

/// `PanicHooks` panicking is the signal that the gate reached the prompt.
#[test]
#[should_panic(expected = "lifecycle-hook prompt should not have been invoked")]
fn project_declared_hook_with_no_rule_reaches_the_prompt() {
    let _ = handle_response(
        hook_response(project_source()),
        &[],
        UserPolicy::empty(),
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    );
}

#[test]
fn project_hook_allowed_by_policy_skips_the_prompt() {
    use boxes::core::policy::HooksPolicy;
    use boxes::wire::policy::WireHookVerdict;

    let policy = UserPolicy::empty().with_hooks(HooksPolicy::empty().with_allow(["/repo"]));
    let (verdict, _) = handle_response(
        hook_response(project_source()),
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert!(
        matches!(
            verdict.lifecycle_hooks.as_slice(),
            [WireHookVerdict::Approved { .. }]
        ),
        "got: {:?}",
        verdict.lifecycle_hooks,
    );
}

#[test]
fn project_hook_denied_by_policy_beats_allow() {
    use boxes::core::policy::HooksPolicy;
    use boxes::wire::policy::WireHookVerdict;

    let policy = UserPolicy::empty().with_hooks(
        HooksPolicy::empty()
            .with_allow(["/repo"])
            .with_deny(["/repo"]),
    );
    let (verdict, _) = handle_response(
        hook_response(project_source()),
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert!(
        matches!(
            verdict.lifecycle_hooks.as_slice(),
            [WireHookVerdict::Denied { .. }]
        ),
        "got: {:?}",
        verdict.lifecycle_hooks,
    );
}

#[test]
fn project_hook_ignored_by_policy_is_dropped_quietly() {
    use boxes::core::policy::HooksPolicy;
    use boxes::wire::policy::WireHookVerdict;

    let policy = UserPolicy::empty().with_hooks(HooksPolicy::empty().with_ignore(["/repo"]));
    let (verdict, _) = handle_response(
        hook_response(project_source()),
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert!(
        matches!(
            verdict.lifecycle_hooks.as_slice(),
            [WireHookVerdict::Ignored { .. }]
        ),
        "got: {:?}",
        verdict.lifecycle_hooks,
    );
}

#[test]
fn attachment_policy_ignore_produces_ignored_verdict() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("themes/draft.toml", "stale\n")]);

    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![WirePendingAttachment {
            id: PendingId::new(1),
            source_pattern: format!("{root}/themes/*.toml"),
            destination: paths::SandboxRelPath::try_new(".config/helix/themes").unwrap(),
            description: None,
            source: project_source(),
        }],
        lifecycle_hooks: vec![],
    };
    let policy = UserPolicy::empty().with_attachments(
        AttachmentsPolicy::empty()
            .with_ignore(["/**/draft.toml"])
            .with_allow(["/**/*.toml"]),
    );

    let (verdict, _) = handle_response(
        response,
        &[],
        policy,
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();
    assert_eq!(verdict.attachments.len(), 1);
    assert!(matches!(
        verdict.attachments[0],
        WireAttachmentVerdict::Ignored { .. }
    ));
}

#[test]
fn unapproved_vars_batched_into_one_hook_call() {
    use std::cell::RefCell;

    struct CountingHook {
        calls: RefCell<usize>,
        batch_sizes: RefCell<Vec<usize>>,
    }
    impl PolicyHooks for CountingHook {
        fn on_var_unapproved(
            &self,
            _: VarsPolicy,
            items: &[Unapproved<'_, str>],
        ) -> HookResult<VarsPolicy> {
            *self.calls.borrow_mut() += 1;
            self.batch_sizes.borrow_mut().push(items.len());
            HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
        }
        fn on_attachment_unapproved(
            &self,
            _: AttachmentsPolicy,
            _: &[Unapproved<'_, camino::Utf8Path>],
        ) -> HookResult<AttachmentsPolicy> {
            panic!("attachment hook not expected")
        }
    }

    // `Inherit` on both so the gate routes them to the hook.
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![
            WirePendingVar {
                id: PendingId::new(1),
                name: "ONE".into(),
                spec: WireVarSpec::Inherit,
                source: package_source("a"),
                carries_user_data: false,
            },
            WirePendingVar {
                id: PendingId::new(2),
                name: "TWO".into(),
                spec: WireVarSpec::Inherit,
                source: package_source("b"),
                carries_user_data: false,
            },
        ],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };

    let hook = CountingHook {
        calls: RefCell::new(0),
        batch_sizes: RefCell::new(Vec::new()),
    };
    let (verdict, _) = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &hook,
        ComposeOptions::default(),
        &pinned_env(&[("ONE", "1"), ("TWO", "2")]),
    )
    .unwrap();

    assert_eq!(*hook.calls.borrow(), 1, "expected exactly one hook call");
    assert_eq!(
        *hook.batch_sizes.borrow(),
        vec![2],
        "expected both vars in the same batch",
    );
    assert_eq!(verdict.vars.len(), 2);
}

#[test]
fn hook_use_rule_with_updated_policy_approves() {
    struct UseRuleHook;
    impl PolicyHooks for UseRuleHook {
        fn on_var_unapproved(
            &self,
            policy: VarsPolicy,
            items: &[Unapproved<'_, str>],
        ) -> HookResult<VarsPolicy> {
            let updated = policy.try_with_allow(["MY_*"]).unwrap();
            HookResult::decided_with_policy(vec![ItemDecision::UseRule; items.len()], updated)
        }
        fn on_attachment_unapproved(
            &self,
            _: AttachmentsPolicy,
            _: &[Unapproved<'_, camino::Utf8Path>],
        ) -> HookResult<AttachmentsPolicy> {
            panic!("not expected")
        }
    }

    // `Inherit` so the var carries user data and reaches the hook.
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "MY_VAR".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("p"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let (verdict, _) = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &UseRuleHook,
        ComposeOptions::default(),
        &pinned_env(&[("MY_VAR", "v")]),
    )
    .unwrap();
    assert!(matches!(verdict.vars[0], WireVarVerdict::Approved { .. }));
}

#[test]
fn hook_use_rule_without_decision_errors_as_hook_contract() {
    struct BadUseRuleHook;
    impl PolicyHooks for BadUseRuleHook {
        fn on_var_unapproved(
            &self,
            _: VarsPolicy,
            items: &[Unapproved<'_, str>],
        ) -> HookResult<VarsPolicy> {
            HookResult::decided(vec![ItemDecision::UseRule; items.len()])
        }
        fn on_attachment_unapproved(
            &self,
            _: AttachmentsPolicy,
            _: &[Unapproved<'_, camino::Utf8Path>],
        ) -> HookResult<AttachmentsPolicy> {
            panic!("not expected")
        }
    }

    // `Inherit` so the var carries user data and reaches the hook.
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "MY_VAR".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("p"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let err = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &BadUseRuleHook,
        ComposeOptions::default(),
        &pinned_env(&[("MY_VAR", "v")]),
    )
    .unwrap_err();
    assert!(
        matches!(err, ComposeError::HookContract { .. }),
        "got: {err:?}",
    );
}

#[test]
fn hook_wrong_decision_count_errors_as_hook_contract() {
    struct WrongCountHook;
    impl PolicyHooks for WrongCountHook {
        fn on_var_unapproved(
            &self,
            _: VarsPolicy,
            _items: &[Unapproved<'_, str>],
        ) -> HookResult<VarsPolicy> {
            HookResult::decided(vec![ItemDecision::AllowOnce, ItemDecision::AllowOnce])
        }
        fn on_attachment_unapproved(
            &self,
            _: AttachmentsPolicy,
            _: &[Unapproved<'_, camino::Utf8Path>],
        ) -> HookResult<AttachmentsPolicy> {
            panic!("not expected")
        }
    }

    // `Inherit` so the var carries user data and reaches the hook.
    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![WirePendingVar {
            id: PendingId::new(1),
            name: "MY_VAR".into(),
            spec: WireVarSpec::Inherit,
            source: package_source("p"),
            carries_user_data: false,
        }],
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let err = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &WrongCountHook,
        ComposeOptions::default(),
        &pinned_env(&[("MY_VAR", "v")]),
    )
    .unwrap_err();
    assert!(
        matches!(err, ComposeError::HookContract { .. }),
        "got: {err:?}",
    );
}

#[test]
fn invalid_pending_attachment_dest_errors() {
    use boxes::core::primitives::AttachmentError;

    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![WirePendingAttachment {
            id: PendingId::new(1),
            source_pattern: "/tmp/nonexistent/*".into(),
            // Empty path passes `SandboxRelPath` validation but
            // `AttachmentDest::try_new` rejects it.
            destination: paths::SandboxRelPath::try_new("").unwrap(),
            description: None,
            source: package_source("p"),
        }],
        lifecycle_hooks: vec![],
    };
    let err = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &PanicHooks,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ComposeError::InvalidPendingAttachmentDest {
                source: AttachmentError::EmptyDest
            }
        ),
        "got: {err:?}",
    );
}

#[test]
fn unapproved_files_batched_into_one_hook_call() {
    use std::cell::RefCell;

    struct CountingHook {
        calls: RefCell<usize>,
        batch_sizes: RefCell<Vec<usize>>,
    }
    impl PolicyHooks for CountingHook {
        fn on_var_unapproved(
            &self,
            _: VarsPolicy,
            _: &[Unapproved<'_, str>],
        ) -> HookResult<VarsPolicy> {
            panic!("var hook not expected")
        }
        fn on_attachment_unapproved(
            &self,
            _: AttachmentsPolicy,
            items: &[Unapproved<'_, camino::Utf8Path>],
        ) -> HookResult<AttachmentsPolicy> {
            *self.calls.borrow_mut() += 1;
            self.batch_sizes.borrow_mut().push(items.len());
            HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("a/conf.toml", "a"), ("b/conf.toml", "b")]);

    let response = ContributionResponse {
        session_id: session_id(),
        vars: vec![],
        attachments: vec![
            WirePendingAttachment {
                id: PendingId::new(1),
                source_pattern: format!("{root}/a/*.toml"),
                destination: paths::SandboxRelPath::try_new(".config/a").unwrap(),
                description: None,
                source: package_source("a"),
            },
            WirePendingAttachment {
                id: PendingId::new(2),
                source_pattern: format!("{root}/b/*.toml"),
                destination: paths::SandboxRelPath::try_new(".config/b").unwrap(),
                description: None,
                source: package_source("b"),
            },
        ],
        lifecycle_hooks: vec![],
    };

    let hook = CountingHook {
        calls: RefCell::new(0),
        batch_sizes: RefCell::new(Vec::new()),
    };
    let (verdict, _) = handle_response(
        response,
        &[],
        UserPolicy::empty(),
        &hook,
        ComposeOptions::default(),
        &pinned_env(&[]),
    )
    .unwrap();

    assert_eq!(*hook.calls.borrow(), 1, "expected exactly one hook call");
    assert_eq!(
        *hook.batch_sizes.borrow(),
        vec![2],
        "expected both files in the same batch",
    );
    assert_eq!(verdict.attachments.len(), 2);
    let ids: Vec<_> = verdict
        .attachments
        .iter()
        .map(verdict_attachment_id)
        .collect();
    assert!(ids.contains(&PendingId::new(1)));
    assert!(ids.contains(&PendingId::new(2)));
}

fn verdict_var_id(v: &WireVarVerdict) -> u32 {
    let id = match v {
        WireVarVerdict::Approved { id, .. }
        | WireVarVerdict::Denied { id, .. }
        | WireVarVerdict::Ignored { id, .. } => *id,
    };
    id.get()
}

fn verdict_attachment_id(v: &WireAttachmentVerdict) -> PendingId {
    match v {
        WireAttachmentVerdict::Approved { id, .. }
        | WireAttachmentVerdict::Denied { id, .. }
        | WireAttachmentVerdict::Ignored { id, .. } => *id,
    }
}
