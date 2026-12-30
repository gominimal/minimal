//! [`Source`], the origin of a primitive, and the `Provenanced*` wrappers that pair a primitive
//! with it.

use core::fmt;

use paths::HostPath;

use crate::core::primitives::{Attachment, ResolvedVar};

/// Where a contribution came from.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// The user's own [`Loadout`](crate::core::loadout::Loadout). Its vars and attachments skip the
    /// `allow` step, and `deny` and `ignore` still apply.
    UserLoadout { name: String },
    /// A project's `minimal.toml`, identified by the project root directory on the client host,
    /// not the config file's path. Repo-relative attachment sources resolve against this directory.
    Project { path: HostPath },
    /// A package's declaration, identified by package name.
    Package { name: String },
}

impl Source {
    /// The directory a loadout's own files live in: `<loadouts_dir>/<name>/`.
    ///
    /// It is derived from the loadout's name, so it is the same beside a flat `<name>.toml` and
    /// holding a `<name>/loadout.toml`.
    ///
    /// `None` for every non-loadout source, and for a name that is not a single non-climbing path
    /// component. A [`LoadoutName`] already rejects those, but wire provenance has not been vetted.
    /// That check is what makes the [`sub_path_unchecked`](paths::AbsPath::sub_path_unchecked)
    /// below sound.
    ///
    /// [`LoadoutName`]: crate::core::loadout::LoadoutName
    #[must_use]
    pub fn loadout_dir(&self, loadouts_dir: &paths::HostAbsPath) -> Option<paths::HostAbsPath> {
        match self {
            Self::UserLoadout { name } => crate::core::lifecyclehook::safe_path_component(name)
                .then(|| loadouts_dir.sub_path_unchecked(name)),
            Self::Project { .. } | Self::Package { .. } => None,
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserLoadout { name } => write!(f, "user loadout `{name}`"),
            Self::Project { path } => write!(f, "project `{path}`"),
            Self::Package { name } => write!(f, "package `{name}`"),
        }
    }
}

/// A type that knows which [`Source`] contributed it.
pub trait Provenanced {
    /// The [`Source`] this item came from.
    fn source(&self) -> &Source;
}

/// A [`ResolvedVar`] tagged with its [`Source`] for the composer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProvenancedVar {
    var: ResolvedVar,
    source: Source,
}

impl ProvenancedVar {
    /// Pairs a resolved variable with its origin.
    #[must_use]
    pub fn new(var: ResolvedVar, source: Source) -> Self {
        Self { var, source }
    }

    /// The wrapped [`ResolvedVar`].
    #[must_use]
    pub fn var(&self) -> &ResolvedVar {
        &self.var
    }

    /// Returns the variable and its source.
    #[must_use]
    pub fn into_parts(self) -> (ResolvedVar, Source) {
        (self.var, self.source)
    }
}

impl Provenanced for ProvenancedVar {
    fn source(&self) -> &Source {
        &self.source
    }
}

/// A [`Attachment`] tagged with its [`Source`] for the composer.
///
/// `follow_symlinks` overrides the compose-level default for this attachment's walk. `None` uses the
/// default.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProvenancedAttachment {
    attachment: Attachment,
    source: Source,
    follow_symlinks: Option<bool>,
}

impl ProvenancedAttachment {
    /// Pairs an attachment with its origin and no follow-symlinks override.
    #[must_use]
    pub fn new(attachment: Attachment, source: Source) -> Self {
        Self {
            attachment,
            source,
            follow_symlinks: None,
        }
    }

    /// Sets the per-attachment follow-symlinks override.
    #[must_use]
    pub fn with_follow_symlinks(mut self, follow_symlinks: Option<bool>) -> Self {
        self.follow_symlinks = follow_symlinks;
        self
    }

    /// The wrapped [`Attachment`].
    #[must_use]
    pub fn attachment(&self) -> &Attachment {
        &self.attachment
    }

    /// The per-attachment follow-symlinks override, or `None` for the compose default.
    #[must_use]
    pub fn follow_symlinks(&self) -> Option<bool> {
        self.follow_symlinks
    }

    /// Returns the attachment, its source and the follow-symlinks override.
    #[must_use]
    pub fn into_parts(self) -> (Attachment, Source, Option<bool>) {
        (self.attachment, self.source, self.follow_symlinks)
    }
}

impl Provenanced for ProvenancedAttachment {
    fn source(&self) -> &Source {
        &self.source
    }
}

/// A package name tagged with its [`Source`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProvenancedPackage {
    package: String,
    source: Source,
}

impl ProvenancedPackage {
    /// Pairs a package name with its origin.
    #[must_use]
    pub fn new(package: impl Into<String>, source: Source) -> Self {
        Self {
            package: package.into(),
            source,
        }
    }

    /// The package name.
    #[must_use]
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Returns the package name and its source.
    #[must_use]
    pub fn into_parts(self) -> (String, Source) {
        (self.package, self.source)
    }
}

impl Provenanced for ProvenancedPackage {
    fn source(&self) -> &Source {
        &self.source
    }
}

/// A [`LifecycleHook`](crate::core::lifecyclehook::LifecycleHook) tagged with
/// its [`Source`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenancedHook {
    hook: crate::core::lifecyclehook::LifecycleHook,
    source: Source,
}

impl ProvenancedHook {
    /// Pairs a hook declaration with its origin.
    #[must_use]
    pub fn new(hook: crate::core::lifecyclehook::LifecycleHook, source: Source) -> Self {
        Self { hook, source }
    }

    /// The wrapped [`LifecycleHook`](crate::core::lifecyclehook::LifecycleHook).
    #[must_use]
    pub fn hook(&self) -> &crate::core::lifecyclehook::LifecycleHook {
        &self.hook
    }

    /// Returns the hook and its source.
    #[must_use]
    pub fn into_parts(self) -> (crate::core::lifecyclehook::LifecycleHook, Source) {
        (self.hook, self.source)
    }
}

impl Provenanced for ProvenancedHook {
    fn source(&self) -> &Source {
        &self.source
    }
}

impl From<crate::wire::primitives::WireSource> for Source {
    fn from(s: crate::wire::primitives::WireSource) -> Self {
        match s {
            crate::wire::primitives::WireSource::UserLoadout { name } => Self::UserLoadout { name },
            crate::wire::primitives::WireSource::Project { path } => Self::Project { path },
            crate::wire::primitives::WireSource::Package { name } => Self::Package { name },
        }
    }
}

impl From<crate::wire::primitives::WirePackageRef> for ProvenancedPackage {
    fn from(p: crate::wire::primitives::WirePackageRef) -> Self {
        Self::new(p.name, p.source.into())
    }
}

/// Fallible because the inner wire `LifecycleHook` may have all three
/// callbacks absent, which the domain type rejects.
impl TryFrom<crate::wire::primitives::WireProvenancedHook> for ProvenancedHook {
    type Error = crate::core::lifecyclehook::Error;
    fn try_from(h: crate::wire::primitives::WireProvenancedHook) -> Result<Self, Self::Error> {
        let hook: crate::core::lifecyclehook::LifecycleHook = h.hook.try_into()?;
        Ok(Self::new(hook, h.source.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loadouts_dir() -> paths::HostAbsPath {
        paths::HostAbsPath::try_new("/cfg/minimal/loadouts").unwrap()
    }

    #[test]
    fn loadout_dir_is_the_name_under_the_loadouts_dir() {
        let source = Source::UserLoadout { name: "dev".into() };
        assert_eq!(
            source.loadout_dir(&loadouts_dir()).map(|p| p.to_string()),
            Some("/cfg/minimal/loadouts/dev".to_string()),
        );
    }

    #[test]
    fn non_loadout_sources_have_no_loadout_dir() {
        let dir = loadouts_dir();
        let project = Source::Project {
            path: HostPath::try_new("/repo").unwrap(),
        };
        let package = Source::Package {
            name: "helix".into(),
        };
        assert_eq!(project.loadout_dir(&dir), None);
        assert_eq!(package.loadout_dir(&dir), None);
    }

    #[test]
    fn a_name_that_escapes_gets_no_loadout_dir() {
        let dir = loadouts_dir();
        for name in ["..", ".", "", "a/b", "a\\b"] {
            let source = Source::UserLoadout { name: name.into() };
            assert_eq!(
                source.loadout_dir(&dir),
                None,
                "`{name}` must not become an anchor",
            );
        }
    }
}
