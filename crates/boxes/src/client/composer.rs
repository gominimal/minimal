//! Client-side composer: runs a user's loadouts through their policy and emits a wire contribution.

use crate::core::compose::{
    AttachmentAnchors, Composable, ComposeError, ComposeOptions, Composition, Contribution, Error,
    StoredEnv, compose_contribution, default_env,
};
use crate::core::loadout::Loadout;
use crate::core::policy::UserPolicy;
use crate::wire::request::WireContribution;

/// Accumulator for a user's loadouts, composed into a [`WireContribution`] by [`Self::compose`].
///
/// User-origin items always reach a `Decided` outcome under [`UserPolicy`], so the compose pass
/// needs no [`PolicyHooks`].
///
/// [`PolicyHooks`]: crate::core::hooks::PolicyHooks
pub struct UserComposer {
    contribution: Contribution,
    /// Names of every loadout already accepted via [`Self::add`]. Attachments are attributed to a
    /// loadout by name, so a duplicate name is rejected.
    seen_names: std::collections::HashSet<crate::core::loadout::LoadoutName>,
    /// Anchors `$LOADOUT_ROOT` in attachment sources: loadout `dev` resolves it to `<dir>/dev`. When
    /// unset, no loadout here can use the reference.
    loadouts_dir: Option<paths::HostAbsPath>,
    /// Emitted on the composed [`WireContribution`] as its own field, never as a var, so it
    /// bypasses the policy gate.
    orientation: crate::core::compose::Orientation,
    env: StoredEnv,
}

impl core::fmt::Debug for UserComposer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserComposer")
            .field("contribution", &self.contribution)
            .field("seen_names", &self.seen_names)
            .field("loadouts_dir", &self.loadouts_dir)
            .field("orientation", &self.orientation)
            .field("env", &"<closure>")
            .finish()
    }
}

impl Default for UserComposer {
    fn default() -> Self {
        Self::new()
    }
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<UserComposer>();
};

impl UserComposer {
    /// An empty composer with the default env lookup ([`std::env::var`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            contribution: Contribution::new(),
            seen_names: std::collections::HashSet::new(),
            loadouts_dir: None,
            orientation: crate::core::compose::Orientation::default(),
            env: default_env(),
        }
    }

    /// Replace the env lookup.
    #[must_use]
    pub fn with_env(mut self, env: StoredEnv) -> Self {
        self.env = env;
        self
    }

    /// Set the directory the added loadouts were read from, which `$LOADOUT_ROOT` in their attachment
    /// sources resolves against. Only the caller knows which config directory the CLI resolved.
    #[must_use]
    pub fn with_loadouts_dir(mut self, dir: paths::HostAbsPath) -> Self {
        self.loadouts_dir = Some(dir);
        self
    }

    /// Set the first-prompt orientation facts to emit on the composed contribution.
    #[must_use]
    pub fn with_orientation(mut self, orientation: crate::core::compose::Orientation) -> Self {
        self.orientation = orientation;
        self
    }

    /// Add a [`Loadout`] to this composer.
    ///
    /// # Errors
    ///
    /// Returns any error the loadout surfaces while resolving inherit
    /// or `InheritWithDefault` variables against `env`.
    pub fn add(&mut self, loadout: Loadout) -> Result<(), Error> {
        // Two loadouts sharing a name would produce attachments under the same
        // `Source::UserLoadout { name }`, and their `follow_symlinks` overrides could not be
        // attributed.
        if self.seen_names.contains(loadout.name()) {
            return Err(Error::DuplicateLoadout {
                name: loadout.name().as_ref().to_string(),
            });
        }
        let name = loadout.name().clone();
        let incoming = loadout.contribute(&*self.env)?;
        // `merge` is atomic: on `Err`, `self.contribution` is untouched.
        self.contribution.merge(incoming)?;
        self.seen_names.insert(name);
        Ok(())
    }

    /// Add every [`Loadout`] in `items` in order, stopping at the first failure.
    ///
    /// # Errors
    ///
    /// Returns the first [`Error`] surfaced by any loadout.
    pub fn add_all<I: IntoIterator<Item = Loadout>>(&mut self, items: I) -> Result<(), Error> {
        for loadout in items {
            self.add(loadout)?;
        }
        Ok(())
    }

    /// The loadouts' layer of a box's spec: `packages`, in the order added, each once, with no key
    /// when no loadout asks for a package. Vars, attachments and hooks stay on the
    /// [`WireContribution`], because the daemon gates them and their values must not reach the
    /// spec bytes.
    #[must_use]
    pub fn loadout_layer(&self) -> toml::Table {
        let mut seen = std::collections::BTreeSet::new();
        let packages: Vec<toml::Value> = self
            .contribution
            .packages()
            .iter()
            .map(crate::core::source::ProvenancedPackage::package)
            .filter(|p| seen.insert(*p))
            .map(|p| toml::Value::String(p.to_owned()))
            .collect();
        let mut layer = toml::Table::new();
        if !packages.is_empty() {
            layer.insert("packages".to_owned(), toml::Value::Array(packages));
        }
        layer
    }

    /// Compose every accumulated loadout against `policy` into the wire form.
    ///
    /// Every item carries `Source::UserLoadout`, so the policy's allow step auto-passes but
    /// `deny` rejects a match and `ignore` silently drops it.
    ///
    /// # Errors
    ///
    /// See [`ComposeError`]. Returns [`ComposeError::HookRequired`] if a `Loadout::contribute`
    /// impl produces a non-user-origin item.
    pub fn compose(
        self,
        policy: UserPolicy,
        options: ComposeOptions,
    ) -> Result<(WireContribution, UserPolicy), ComposeError> {
        // Tilde fallback when the loadout declares no HOME.
        let home_fallback = (*self.env)("HOME").ok();
        let anchors = AttachmentAnchors::home(home_fallback.as_deref())
            .with_loadouts_dir(self.loadouts_dir.as_ref());
        let (composition, final_policy) =
            compose_contribution(self.contribution, &[], policy, None, options, anchors)?;
        Ok((
            composition_to_wire(composition, self.orientation),
            final_policy,
        ))
    }
}

fn composition_to_wire(
    composition: Composition,
    orientation: crate::core::compose::Orientation,
) -> WireContribution {
    let (vars, attachments, packages, lifecycle_hooks) = composition.into_parts();
    WireContribution {
        vars: vars.into_iter().map(Into::into).collect(),
        attachments: attachments.into_iter().map(Into::into).collect(),
        lifecycle_hooks: lifecycle_hooks.into_iter().map(Into::into).collect(),
        requested_packages: packages.into_iter().map(Into::into).collect(),
        orientation: orientation.into(),
        entry: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::compose::Composable;
    use crate::core::lifecyclehook::{HookScript, LifecycleHook};
    use crate::core::loadout::LoadoutName;
    use crate::core::policy::VarsPolicy;
    use crate::core::primitives::{Attachment, AttachmentDest, StrictVarName, VarValue};

    fn loadout_named(name: &str) -> Loadout {
        Loadout::new(LoadoutName::try_new(name).unwrap())
    }

    #[test]
    fn vars_serialize_into_wire_form() {
        let mut composer = UserComposer::new();
        composer
            .add(
                loadout_named("dev")
                    .with_var(
                        StrictVarName::try_new("EDITOR").unwrap(),
                        VarValue::specified("hx"),
                    )
                    .with_var(
                        StrictVarName::try_new("http_proxy").unwrap(),
                        VarValue::specified("http://proxy:3128"),
                    ),
            )
            .unwrap();
        let (mut wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        let json = serde_json_lenient::to_value(&wire).unwrap();
        assert_eq!(json["env_vars"].as_array().map(Vec::len), Some(2));
        assert!(json.get("vars").is_none(), "got: {json}");
        assert!(wire.vars.iter().any(|v| v.var.name == "http_proxy"));
        wire.vars.retain(|v| v.var.name == "EDITOR");
        assert_eq!(wire.vars.len(), 1);
        assert_eq!(wire.vars[0].var.name, "EDITOR");
        assert_eq!(wire.vars[0].var.value, "hx");
        assert!(matches!(
            wire.vars[0].source,
            crate::wire::primitives::WireSource::UserLoadout { ref name } if name == "dev"
        ));
    }

    #[test]
    fn orientation_rides_the_wire_as_a_field_not_a_var() {
        let composer = UserComposer::new().with_orientation(crate::core::compose::Orientation {
            loadouts_display: "default".into(),
        });
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        assert_eq!(wire.orientation.loadouts_display, "default");
        assert!(wire.vars.is_empty(), "orientation must not be a var");

        let (wire, _) = UserComposer::new()
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        assert!(
            wire.orientation.loadouts_display.is_empty(),
            "expected empty, got {:?}",
            wire.orientation.loadouts_display
        );
    }

    #[test]
    fn orientation_survives_extend_from_wire() {
        let composer = UserComposer::new().with_orientation(crate::core::compose::Orientation {
            loadouts_display: "helix, fish".into(),
        });
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        let mut composition = crate::core::compose::Composition::default();
        composition.extend_from_wire(wire).unwrap();
        assert_eq!(composition.orientation().loadouts_display, "helix, fish");
    }

    /// `Inherit` vars carry user data and so pass through the policy gate. A `Specified` literal
    /// would bypass it and both vars would survive.
    #[test]
    fn ignore_filters_user_vars() {
        let policy =
            UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_ignore(["_*"]).unwrap());
        let mut composer = UserComposer::new().with_env(Box::new(|name| match name {
            "_TMP" => Ok("t".to_string()),
            "EDITOR" => Ok("hx".to_string()),
            _ => Err(std::env::VarError::NotPresent),
        }));
        composer
            .add(
                loadout_named("dev")
                    .with_var(StrictVarName::try_new("_TMP").unwrap(), VarValue::Inherit)
                    .with_var(StrictVarName::try_new("EDITOR").unwrap(), VarValue::Inherit),
            )
            .unwrap();
        let (wire, _) = composer.compose(policy, ComposeOptions::default()).unwrap();
        assert_eq!(wire.vars.len(), 1);
        assert_eq!(wire.vars[0].var.name, "EDITOR");
    }

    #[test]
    fn packages_and_hooks_pass_through() {
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::inline("echo hi"))
            .build()
            .unwrap();
        let mut composer = UserComposer::new();
        composer
            .add(
                loadout_named("dev")
                    .with_package("helix")
                    .with_lifecycle_hook(hook),
            )
            .unwrap();
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        assert_eq!(wire.requested_packages.len(), 1);
        assert_eq!(wire.requested_packages[0].name, "helix");
        assert_eq!(wire.lifecycle_hooks.len(), 1);
    }

    #[test]
    fn loadout_contribution_feeds_the_loadout_layer() {
        assert!(UserComposer::new().loadout_layer().is_empty());

        let mut composer = UserComposer::new();
        composer
            .add_all([
                loadout_named("dev")
                    .with_package("helix")
                    .with_package("ripgrep")
                    .with_var(
                        StrictVarName::try_new("EDITOR").unwrap(),
                        VarValue::specified("hx"),
                    ),
                loadout_named("extra")
                    .with_package("ripgrep")
                    .with_package("fish"),
            ])
            .unwrap();
        let layer = composer.loadout_layer();
        let expected: toml::Table =
            toml::from_str(r#"packages = ["helix", "ripgrep", "fish"]"#).unwrap();
        assert_eq!(layer, expected);
        assert!(!toml::to_string(&layer).unwrap().contains("hx"));
        assert_eq!(composer.loadout_layer(), layer);
    }

    #[test]
    fn add_rejects_duplicate_loadout_names() {
        let l1 = loadout_named("dev");
        let l2 = loadout_named("dev");
        let mut composer = UserComposer::new();
        composer.add(l1).unwrap();
        let err = composer.add(l2).unwrap_err();
        assert!(
            matches!(err, Error::DuplicateLoadout { ref name } if name == "dev"),
            "got: {err:?}",
        );
    }

    #[test]
    fn per_loadout_follow_symlinks_stamps_onto_contributed_attachments() {
        use crate::core::primitives::{Attachment, AttachmentDest};

        let attachment = Attachment::new(
            "/tmp/whatever",
            AttachmentDest::try_new("etc/whatever").unwrap(),
        );
        let opted_in = loadout_named("follow")
            .with_attachment(attachment.clone())
            .with_follow_symlinks(true);
        let inherit = loadout_named("inherit").with_attachment(attachment);

        let contrib_in = opted_in
            .contribute(&|_| Err(std::env::VarError::NotPresent))
            .unwrap();
        assert_eq!(contrib_in.attachments.len(), 1);
        assert_eq!(contrib_in.attachments[0].follow_symlinks(), Some(true));

        let contrib_none = inherit
            .contribute(&|_| Err(std::env::VarError::NotPresent))
            .unwrap();
        assert_eq!(contrib_none.attachments.len(), 1);
        assert_eq!(contrib_none.attachments[0].follow_symlinks(), None);
    }

    #[test]
    fn add_all_runs_a_sequence_of_loadouts() {
        let l1 = loadout_named("a").with_var(
            StrictVarName::try_new("EDITOR").unwrap(),
            VarValue::specified("hx"),
        );
        let l2 = loadout_named("b").with_var(
            StrictVarName::try_new("LANG").unwrap(),
            VarValue::specified("C"),
        );
        let mut composer = UserComposer::new();
        composer.add_all([l1, l2]).unwrap();
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        assert_eq!(wire.vars.len(), 2);
    }

    #[test]
    fn with_env_overrides_lookup_for_inheriting_vars() {
        let loadout = loadout_named("dev")
            .with_var(StrictVarName::try_new("LANG").unwrap(), VarValue::Inherit);
        let mut composer = UserComposer::new().with_env(Box::new(|name| {
            if name == "LANG" {
                Ok("en_US.UTF-8".into())
            } else {
                Err(std::env::VarError::NotPresent)
            }
        }));
        composer.add(loadout).unwrap();
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        assert_eq!(wire.vars.len(), 1);
        assert_eq!(wire.vars[0].var.name, "LANG");
        assert_eq!(wire.vars[0].var.value, "en_US.UTF-8");
    }

    #[test]
    fn loadout_contributes_all_four_kinds() {
        let tmp = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let file = root.join("conf.toml");
        std::fs::write(file.as_std_path(), "x").unwrap();
        let attachment = Attachment::new(
            file.as_str(),
            AttachmentDest::try_new("etc/conf.toml").unwrap(),
        );

        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::inline("echo hi"))
            .build()
            .unwrap();

        let loadout = loadout_named("dev")
            .with_var(
                StrictVarName::try_new("EDITOR").unwrap(),
                VarValue::specified("hx"),
            )
            .with_package("helix")
            .with_attachment(attachment)
            .with_lifecycle_hook(hook);

        let mut composer = UserComposer::new();
        composer.add(loadout).unwrap();
        let (wire, _) = composer
            .compose(UserPolicy::empty(), ComposeOptions::default())
            .unwrap();
        assert_eq!(wire.vars.len(), 1);
        assert_eq!(wire.attachments.len(), 1);
        assert_eq!(wire.requested_packages.len(), 1);
        assert_eq!(wire.lifecycle_hooks.len(), 1);
    }
}
