//! Project-level [`Composable`] implementation.
//!
//! [`ProjectComposable`] pairs a project's [`Session`] block with its project path and tags every
//! primitive with [`Source::Project`]. Unlike [`Loadout`], it resolves vars strictly: a bare
//! `{ inherit = true }` that the environment does not carry fails activation, where a loadout
//! warns and drops it.
//!
//! [`Session`]: crate::Session
//! [`Composable`]: boxtypes::core::compose::Composable
//! [`Source::Project`]: boxtypes::core::source::Source::Project
//! [`Loadout`]: boxtypes::core::loadout::Loadout

use boxtypes::core::compose::{Composable, Contribution, Error, contribute_primitives};
use boxtypes::core::source::Source;
use paths::HostPath;

use crate::Session;

/// A project's `[session]` block paired with its project path.
#[derive(Debug, Clone)]
pub struct ProjectComposable {
    project_path: HostPath,
    session: Session,
}

impl ProjectComposable {
    /// Pair a session block with its project path.
    #[must_use]
    pub fn new(project_path: HostPath, session: Session) -> Self {
        Self {
            project_path,
            session,
        }
    }
}

impl Composable for ProjectComposable {
    /// Materialize the block as a [`Contribution`], tagging every primitive with
    /// [`Source::Project`].
    ///
    /// [`Source::Project`]: boxtypes::core::source::Source::Project
    fn contribute(
        self,
        env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Contribution, Error> {
        let source = Source::Project {
            path: self.project_path,
        };
        // Lifecycle hooks are composed like any other primitive. Unlike a loadout's, they face the
        // user's `[hooks]` policy before they run, because a hook is arbitrary code. The composer
        // applies that gate, so nothing is dropped here.
        contribute_primitives(
            &source,
            self.session.packages,
            self.session.vars,
            self.session.vars_lenient,
            self.session.attachments,
            self.session.lifecycle_hooks,
            env,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxtypes::core::source::Provenanced;
    use indoc::indoc;

    #[test]
    fn contribute_populates_every_domain_with_project_provenance() {
        let mf = crate::File::from_toml_bytes(indoc! {
            r#"
            [defaults.session]
            packages = ["rustc", "cargo"]
            attachments = [
                { dest = "~/.cargo/config.toml", source = "config/cargo.toml" },
            ]

            [defaults.session.env_vars]
            RUST_LOG         = "info"
            CARGO_TERM_COLOR = "always"

            [[defaults.session.lifecycle_hooks]]
            on_activate = { type = "inline", value = "cargo check --workspace >/dev/null 2>&1 || true" }
            "#
        }
        .as_bytes())
        .unwrap();
        let session = mf.session.expect("populated block parses");
        let path = HostPath::try_new("/some/project").unwrap();
        let comp = ProjectComposable::new(path.clone(), session);

        // Never touched — no Inherit-shaped vars in this fixture.
        let env = |_: &str| Err(std::env::VarError::NotPresent);
        let contribution = comp.contribute(&env).expect("contribute succeeds");

        assert_eq!(contribution.vars().len(), 2);
        assert_eq!(contribution.attachments().len(), 1);
        assert_eq!(contribution.packages().len(), 2);
        assert_eq!(contribution.lifecycle_hooks().len(), 1);

        let expected_source = Source::Project { path };
        for pv in contribution.vars() {
            assert_eq!(pv.source(), &expected_source);
        }
        for pp in contribution.attachments() {
            assert_eq!(pp.source(), &expected_source);
        }
        for pp in contribution.packages() {
            assert_eq!(pp.source(), &expected_source);
        }
        for ph in contribution.lifecycle_hooks() {
            assert_eq!(ph.source(), &expected_source);
        }
    }

    /// A project diverges from [`Loadout::contribute`]: a `{ inherit = true }` var whose env lookup
    /// returns `NotPresent` is a composition [`Error`], where a loadout warns and drops it.
    ///
    /// [`Loadout::contribute`]: boxtypes::core::loadout::Loadout::contribute
    #[test]
    fn inherit_without_env_surfaces_as_error() {
        let mf = crate::File::from_toml_bytes(
            indoc! {
                r#"
            [defaults.session.env_vars]
            DATABASE_URL = { inherit = true }
            "#
            }
            .as_bytes(),
        )
        .unwrap();
        let session = mf.session.expect("populated block parses");
        let comp = ProjectComposable::new(HostPath::try_new("/proj").unwrap(), session);

        let env = |_: &str| Err(std::env::VarError::NotPresent);
        let err = comp.contribute(&env).expect_err("inherit lookup fails");
        assert!(matches!(err, Error::Var { .. }));
    }

    /// A `{ inherit = true, default = "..." }` var whose env lookup returns `NotPresent` falls back
    /// to the default, as in a loadout.
    #[test]
    fn inherit_with_default_falls_back_when_absent() {
        let mf = crate::File::from_toml_bytes(
            indoc! {
                r#"
            [defaults.session.env_vars]
            DATABASE_URL = { inherit = true, default = "postgres://localhost/dev" }
            "#
            }
            .as_bytes(),
        )
        .unwrap();
        let session = mf.session.expect("populated block parses");
        let comp = ProjectComposable::new(HostPath::try_new("/proj").unwrap(), session);

        let env = |_: &str| Err(std::env::VarError::NotPresent);
        let contribution = comp.contribute(&env).expect("fallback resolves");
        assert_eq!(contribution.vars().len(), 1);
        assert_eq!(
            contribution.vars()[0].var().value(),
            "postgres://localhost/dev"
        );
    }
}
