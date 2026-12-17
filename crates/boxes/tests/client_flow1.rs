//! Client side of session creation, flow 1: TOML loadout → [`UserComposer`] → `WireContribution`,
//! through the crate's public surface only.

use std::collections::HashMap;

use boxes::client::composer::UserComposer;
use boxes::core::compose::{ComposeError, ComposeOptions, StoredEnv};
use boxes::core::loadout::Loadout;
use boxes::core::policy::{AttachmentsPolicy, UserPolicy, VarsPolicy};
use boxes::core::source::Source;
use boxes::wire::primitives::WireSource;
use camino::Utf8Path;

fn pinned_env(pairs: &[(&str, &str)]) -> StoredEnv {
    let owned: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    Box::new(move |name: &str| {
        owned
            .get(name)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)
    })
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

/// Asserts that two paths resolve to the same file, tolerating canonicalization differences such
/// as macOS's `/tmp` → `/private/tmp`.
fn assert_paths_equivalent(actual: &str, expected: impl AsRef<std::path::Path>) {
    let actual_canon = std::fs::canonicalize(actual).expect("canonicalize actual");
    let expected_canon = std::fs::canonicalize(expected).expect("canonicalize expected");
    assert_eq!(
        actual_canon, expected_canon,
        "paths don't resolve to the same file",
    );
}

#[test]
fn happy_path_one_of_each() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("dotfiles/helix/config.toml", "theme = 'nord'\n")]);

    let src = format!(
        r#"name = "dev"
packages = ["helix"]

[env_vars]
EDITOR = "hx"

[[patches]]
dest = ".config/helix/config.toml"
source = "{root}/dotfiles/helix/config.toml"

[[lifecycle_hooks]]
on_activate = {{ type = "inline", value = "echo activated" }}
"#,
    );

    let loadout: Loadout = toml::from_str(&src).expect("loadout deserialize");
    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add(loadout).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    assert_eq!(wire.vars.len(), 1);
    assert_eq!(wire.vars[0].var.name, "EDITOR");
    assert_eq!(wire.vars[0].var.value, "hx");

    assert_eq!(wire.attachments.len(), 1);
    assert_eq!(wire.requested_packages.len(), 1);
    assert_eq!(wire.requested_packages[0].name, "helix");
    assert_eq!(wire.lifecycle_hooks.len(), 1);

    let sources = [
        &wire.vars[0].source,
        &wire.attachments[0].source,
        &wire.requested_packages[0].source,
        &wire.lifecycle_hooks[0].source,
    ];
    assert!(
        sources
            .iter()
            .all(|s| matches!(s, WireSource::UserLoadout { name } if name == "dev")),
        "expected every item to carry UserLoadout `dev`; got: {sources:?}",
    );
}

#[test]
fn multiple_loadouts_preserve_per_item_provenance() {
    let l1: Loadout = toml::from_str(
        r#"name = "first"
[env_vars]
EDITOR = "hx"
"#,
    )
    .unwrap();
    let l2: Loadout = toml::from_str(
        r#"name = "second"
[env_vars]
LANG = "sjn_IV"
"#,
    )
    .unwrap();

    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add_all([l1, l2]).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    assert_eq!(wire.vars.len(), 2);

    let editor = wire
        .vars
        .iter()
        .find(|sv| sv.var.name == "EDITOR")
        .expect("EDITOR missing from wire output");
    assert!(
        matches!(&editor.source, WireSource::UserLoadout { name } if name == "first"),
        "expected EDITOR source UserLoadout `first`, got: {:?}",
        editor.source,
    );

    let lang = wire
        .vars
        .iter()
        .find(|sv| sv.var.name == "LANG")
        .expect("LANG missing from wire output");
    assert!(
        matches!(&lang.source, WireSource::UserLoadout { name } if name == "second"),
        "expected LANG source UserLoadout `second`, got: {:?}",
        lang.source,
    );
}

#[test]
fn inherit_uses_env_value() {
    let loadout: Loadout = toml::from_str(
        r#"name = "dev"
[env_vars]
LANG = { inherit = true }
TERM = { inherit = true, default = "xterm-256color" }
"#,
    )
    .unwrap();

    let env = pinned_env(&[("LANG", "sjn_IV"), ("TERM", "wezterm")]);
    let mut composer = UserComposer::new().with_env(env);
    composer.add(loadout).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    assert_eq!(wire.vars.len(), 2);
    let by_name: HashMap<&str, &str> = wire
        .vars
        .iter()
        .map(|sv| (sv.var.name.as_str(), sv.var.value.as_str()))
        .collect();
    assert_eq!(by_name.get("LANG"), Some(&"sjn_IV"));
    assert_eq!(by_name.get("TERM"), Some(&"wezterm"));
}

#[test]
fn inherit_with_default_falls_back_when_env_missing() {
    let loadout: Loadout = toml::from_str(
        r#"name = "dev"
[env_vars]
LANG = { inherit = true, default = "sjn_IV" }
"#,
    )
    .unwrap();

    let env = pinned_env(&[]); // LANG deliberately absent
    let mut composer = UserComposer::new().with_env(env);
    composer.add(loadout).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();
    assert_eq!(wire.vars.len(), 1);
    assert_eq!(wire.vars[0].var.value, "sjn_IV");
}

#[test]
fn tilde_attachment_source_expands_against_env_home() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("dotfiles/helix/config.toml", "theme = 'nord'\n")]);

    let loadout: Loadout = toml::from_str(
        r#"name = "dev"

[[patches]]
dest = ".config/helix/config.toml"
source = "~/dotfiles/helix/config.toml"
"#,
    )
    .unwrap();

    let env = pinned_env(&[("HOME", root.as_str())]);
    let mut composer = UserComposer::new().with_env(env);
    composer.add(loadout).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();
    assert_eq!(wire.attachments.len(), 1);
    let host_path = wire.attachments[0].attachment.host_path.as_str();

    // Check the shape first: a canonicalize-driven prefix swap (macOS `/tmp` → `/private/tmp`) would
    // mask a bug in expansion. Both ends are anchored to catch a missing prefix or suffix.
    assert!(
        host_path.starts_with(root.as_str()) && host_path.ends_with("dotfiles/helix/config.toml"),
        "expected <{root}>/dotfiles/helix/config.toml, got: {host_path}",
    );
    assert_paths_equivalent(
        host_path,
        root.join("dotfiles/helix/config.toml").as_std_path(),
    );
}

#[test]
fn multi_file_attachment_fans_out() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(
        root,
        [
            ("dotfiles/helix/themes/nord.toml", "# nord\n"),
            ("dotfiles/helix/themes/nord-light.toml", "# nord-light\n"),
            ("dotfiles/helix/themes/notes.md", "noise"),
        ],
    );

    let src = format!(
        r#"name = "dev"

[[patches]]
dest = ".config/helix/themes"
source = "{root}/dotfiles/helix/themes/**/*.toml"
"#,
    );
    let loadout: Loadout = toml::from_str(&src).unwrap();
    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add(loadout).unwrap();
    let (mut wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    // `readdir` order is not defined, so sort by destination.
    wire.attachments.sort_by(|a, b| {
        a.attachment
            .destination
            .as_str()
            .cmp(b.attachment.destination.as_str())
    });
    let dests: Vec<&str> = wire
        .attachments
        .iter()
        .map(|sp| sp.attachment.destination.as_str())
        .collect();
    assert_eq!(
        dests,
        [
            ".config/helix/themes/nord-light.toml",
            ".config/helix/themes/nord.toml",
        ]
    );
}

// Both vars use `inherit = true`, because the policy gate skips vars that carry no user data.
#[test]
fn ignore_filters_user_var() {
    let loadout: Loadout = toml::from_str(
        r#"name = "dev"
[env_vars]
EDITOR = { inherit = true }
_TMP = { inherit = true }
"#,
    )
    .unwrap();

    let vars_policy = VarsPolicy::empty().try_with_ignore(["_*"]).unwrap();
    let policy = UserPolicy::empty().with_vars(vars_policy);
    let mut composer =
        UserComposer::new().with_env(pinned_env(&[("EDITOR", "hx"), ("_TMP", "skip")]));
    composer.add(loadout).unwrap();
    let (wire, _) = composer.compose(policy, ComposeOptions::default()).unwrap();

    let names: Vec<&str> = wire.vars.iter().map(|sv| sv.var.name.as_str()).collect();
    assert_eq!(names, ["EDITOR"]);
}

// The source and the deny pattern both use `**`: the source recurses under `themes/` so the nested
// `.bak` is considered, and globset's `*` does not cross `/`, so the deny needs `**` to match
// anywhere in the absolute path.
#[test]
fn ignore_filters_user_attachment() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(
        root,
        [
            ("dotfiles/helix/themes/nord.toml", "# nord\n"),
            ("dotfiles/helix/themes/backups/nord.toml.bak", "stale\n"),
        ],
    );

    let src = format!(
        r#"name = "dev"

[[patches]]
dest = ".config/helix/themes"
source = "{root}/dotfiles/helix/themes/**/*"
"#,
    );
    let loadout: Loadout = toml::from_str(&src).unwrap();

    let attachment_policy = AttachmentsPolicy::empty().with_ignore(["/**/*.bak"]);
    let policy = UserPolicy::empty().with_attachments(attachment_policy);
    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add(loadout).unwrap();
    let (wire, _) = composer.compose(policy, ComposeOptions::default()).unwrap();

    assert_eq!(wire.attachments.len(), 1);
    let host_path = wire.attachments[0].attachment.host_path.as_str();
    assert!(
        host_path.starts_with(root.as_str())
            && host_path.ends_with("dotfiles/helix/themes/nord.toml"),
        "expected <{root}>/dotfiles/helix/themes/nord.toml, got: {host_path}",
    );
}

#[test]
fn deny_rejects_user_attachment() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("dotfiles/secrets/id_rsa", "PRIVATE\n")]);

    let src = format!(
        r#"name = "dev"

[[patches]]
dest = ".ssh/id_rsa"
source = "{root}/dotfiles/secrets/id_rsa"
"#,
    );
    let loadout: Loadout = toml::from_str(&src).unwrap();

    let attachment_policy = AttachmentsPolicy::empty().with_deny(["/**/id_rsa"]);
    let policy = UserPolicy::empty().with_attachments(attachment_policy);

    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add(loadout).unwrap();
    let err = composer
        .compose(policy, ComposeOptions::default())
        .unwrap_err();
    match err {
        ComposeError::Denied { what, from } => {
            assert!(
                what.ends_with("dotfiles/secrets/id_rsa"),
                "expected denied path to end with secrets/id_rsa, got: {what}",
            );
            assert!(
                matches!(from, Source::UserLoadout { ref name } if name == "dev"),
                "expected UserLoadout source, got: {from:?}",
            );
        }
        other => panic!("expected ComposeError::Denied, got: {other:?}"),
    }
}

// The var uses `inherit = true`, because the policy fires only on vars that carry user data.
#[test]
fn deny_rejects_user_var() {
    let loadout: Loadout = toml::from_str(
        r#"name = "dev"
[env_vars]
AWS_KEY = { inherit = true }
"#,
    )
    .unwrap();

    let vars_policy = VarsPolicy::empty().try_with_deny(["AWS_*"]).unwrap();
    let policy = UserPolicy::empty().with_vars(vars_policy);

    let mut composer = UserComposer::new().with_env(pinned_env(&[("AWS_KEY", "leaked")]));
    composer.add(loadout).unwrap();
    let err = composer
        .compose(policy, ComposeOptions::default())
        .unwrap_err();
    match err {
        ComposeError::Denied { what, from } => {
            assert_eq!(what, "AWS_KEY");
            assert!(
                matches!(from, Source::UserLoadout { ref name } if name == "dev"),
                "expected UserLoadout source, got: {from:?}",
            );
        }
        other => panic!("expected ComposeError::Denied, got: {other:?}"),
    }
}

#[test]
fn wire_contribution_round_trips_through_json() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    fixture_tree(root, [("dotfiles/helix/config.toml", "theme = 'nord'\n")]);

    let src = format!(
        r#"name = "dev"
packages = ["helix"]

[env_vars]
LANG = "sjn_IV"

[[patches]]
dest = ".config/helix/config.toml"
source = "{root}/dotfiles/helix/config.toml"

[[lifecycle_hooks]]
on_activate = {{ type = "inline", value = "echo activated" }}
"#,
    );
    let loadout: Loadout = toml::from_str(&src).unwrap();
    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add(loadout).unwrap();
    let (contribution, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    let json = serde_json_lenient::to_string(&contribution).unwrap();
    let decoded: boxes::wire::request::WireContribution =
        serde_json_lenient::from_str(&json).unwrap();

    assert_eq!(decoded.vars.len(), 1);
    assert_eq!(decoded.vars[0].var.value, "sjn_IV");
    assert_eq!(decoded.attachments.len(), 1);
    assert_eq!(decoded.lifecycle_hooks.len(), 1);
    assert_eq!(decoded.requested_packages.len(), 1);
}

/// Two loadouts that ship files: `dev/`, and an `ops/` tree that `dev`'s patterns must never reach.
fn loadouts_dir_fixture(root: &Utf8Path) {
    fixture_tree(
        root,
        [
            ("dev/config.toml", "theme = 'nord'\n"),
            ("dev/themes/nord.toml", "# nord\n"),
            ("dev/themes/notes.md", "noise"),
            ("ops/config.toml", "theme = 'not-yours'\n"),
        ],
    );
}

#[test]
fn loadout_root_resolves_to_the_directory_beside_the_loadout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    loadouts_dir_fixture(root);
    std::fs::write(
        root.join("dev.toml").as_std_path(),
        r#"
[[patches]]
dest = ".config/helix/config.toml"
source = "$LOADOUT_ROOT/config.toml"

[[patches]]
dest = ".config/helix/themes"
source = "${LOADOUT_ROOT}/themes/**/*.toml"
"#,
    )
    .unwrap();

    // Read from disk so the loadout is named after its file, which picks the directory.
    let loadout = boxes::client::disk::read_loadout_file(root.join("dev.toml").as_std_path())
        .expect("fixture loadout loads");
    let mut composer = UserComposer::new()
        .with_env(pinned_env(&[]))
        .with_loadouts_dir(paths::HostAbsPath::try_new(root.to_owned()).unwrap());
    composer.add(loadout).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    let mut resolved: Vec<(&str, &str)> = wire
        .attachments
        .iter()
        .map(|p| {
            (
                p.attachment.host_path.as_str(),
                p.attachment.destination.as_utf8_path().as_str(),
            )
        })
        .collect();
    resolved.sort_unstable();
    assert_eq!(resolved.len(), 2, "got: {resolved:?}");
    assert_paths_equivalent(resolved[0].0, root.join("dev/config.toml").as_std_path());
    assert_paths_equivalent(
        resolved[1].0,
        root.join("dev/themes/nord.toml").as_std_path(),
    );
    assert!(
        resolved.iter().all(|(host, _)| !host.contains("/ops/")),
        "a loadout's root must not reach a sibling loadout's files: {resolved:?}",
    );
    assert_eq!(
        resolved.iter().map(|(_, dest)| *dest).collect::<Vec<_>>(),
        vec![
            ".config/helix/config.toml",
            ".config/helix/themes/nord.toml"
        ],
    );
}

#[test]
fn loadout_root_is_the_same_directory_under_both_layouts() {
    const ATTACHMENTS: &str = r#"
[[patches]]
dest = ".config/helix/config.toml"
source = "$LOADOUT_ROOT/config.toml"

[[patches]]
dest = ".config/helix/themes"
source = "${LOADOUT_ROOT}/themes/**/*.toml"
"#;

    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    loadouts_dir_fixture(root);

    std::fs::write(root.join("dev.toml").as_std_path(), ATTACHMENTS).unwrap();
    fixture_tree(
        root,
        [
            ("vc/config.toml", "theme = 'nord'\n"),
            ("vc/themes/nord.toml", "# nord\n"),
        ],
    );
    std::fs::write(root.join("vc/loadout.toml").as_std_path(), ATTACHMENTS).unwrap();

    let sources_for = |name: &str| -> Vec<String> {
        let loadout_name = boxes::core::loadout::LoadoutName::try_new(name).unwrap();
        let (loadout, _layout) =
            boxes::client::disk::load_loadout(root.as_std_path(), &loadout_name)
                .expect("fixture loadout loads");
        let mut composer = UserComposer::new()
            .with_env(pinned_env(&[]))
            .with_loadouts_dir(paths::HostAbsPath::try_new(root.to_owned()).unwrap());
        composer.add(loadout).unwrap();
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        let mut hosts: Vec<String> = wire
            .attachments
            .iter()
            .map(|p| p.attachment.host_path.as_str().to_owned())
            .collect();
        hosts.sort_unstable();
        hosts
    };

    let flat = sources_for("dev");
    let directory = sources_for("vc");

    assert_eq!(flat.len(), 2, "got: {flat:?}");
    assert_eq!(directory.len(), 2, "got: {directory:?}");
    assert_paths_equivalent(&directory[0], root.join("vc/config.toml").as_std_path());
    assert_paths_equivalent(
        &directory[1],
        root.join("vc/themes/nord.toml").as_std_path(),
    );

    let rebased: Vec<String> = directory
        .iter()
        .map(|p| p.replace("/vc/", "/dev/"))
        .collect();
    assert_eq!(
        rebased, flat,
        "the layouts must anchor identically: {directory:?} vs {flat:?}",
    );
}

#[test]
fn a_loadout_root_var_does_not_redirect_attachment_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8Path::from_path(tmp.path()).unwrap();
    loadouts_dir_fixture(root);
    let src = format!(
        r#"
[env_vars]
LOADOUT_ROOT = "{root}/ops"

[[patches]]
dest = ".config/helix/config.toml"
source = "$LOADOUT_ROOT/config.toml"
"#,
    );
    std::fs::write(root.join("dev.toml").as_std_path(), src).unwrap();

    let loadout = boxes::client::disk::read_loadout_file(root.join("dev.toml").as_std_path())
        .expect("fixture loadout loads");
    let mut composer = UserComposer::new()
        .with_env(pinned_env(&[]))
        .with_loadouts_dir(paths::HostAbsPath::try_new(root.to_owned()).unwrap());
    composer.add(loadout).unwrap();
    let (wire, _) = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .unwrap();

    assert_eq!(wire.attachments.len(), 1);
    assert_paths_equivalent(
        wire.attachments[0].attachment.host_path.as_str(),
        root.join("dev/config.toml").as_std_path(),
    );
    assert_eq!(wire.vars.len(), 1);
    assert_eq!(wire.vars[0].var.name, "LOADOUT_ROOT");
    assert_eq!(wire.vars[0].var.value, format!("{root}/ops"));
}

#[test]
fn loadout_root_without_a_loadouts_dir_fails_the_composition() {
    let loadout: Loadout = toml::from_str(
        r#"name = "dev"

[[patches]]
dest = ".config/helix/config.toml"
source = "$LOADOUT_ROOT/config.toml"
"#,
    )
    .unwrap();
    let mut composer = UserComposer::new().with_env(pinned_env(&[]));
    composer.add(loadout).unwrap();
    let err = composer
        .compose(UserPolicy::empty(), ComposeOptions::default())
        .expect_err("no loadouts dir means no anchor");
    assert!(
        matches!(
            err,
            ComposeError::Expansion(
                boxes::core::expansion::ExpandError::LoadoutRootUnavailable { .. }
            )
        ),
        "got: {err:?}",
    );
}
