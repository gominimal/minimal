//! Package-level [`Composable`]: [`PackageComposable`] materializes the runtime env a single
//! package injects, tagged [`Source::Package`].
//!
//! It reads `env_state_wiring` (one var per entry, value `/state/<prefix>`) and `env_dir_mappings`
//! and `env_file_mappings` (one attachment per entry, source == dest == the `path` field). Entries with
//! `class = 'Credential` are dropped by the extractor, `read_only` is discarded because it has no
//! meaning under copy semantics, and `class = 'State` entries flow through as ordinary attachments that
//! [`AttachmentsPolicy`] can gate.
//!
//! [`Composable`]: boxes::core::compose::Composable
//! [`Source::Package`]: boxes::core::source::Source::Package
//! [`AttachmentsPolicy`]: boxes::core::policy::AttachmentsPolicy

use boxes::core::compose::{Composable, Contribution, Error};
use boxes::core::primitives::{Attachment, AttachmentDest, ResolvedVar, VarValue};
use boxes::core::source::{ProvenancedAttachment, ProvenancedVar, Source};

/// One `env_state_wiring` entry: an env var the package wants
/// pointed at a `/state/<prefix>` directory in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateWiring {
    /// The env var name to set inside the session.
    pub env_var: String,
    /// The subdirectory under `/state` this var should point at.
    /// The composed value is `/state/<prefix>` verbatim.
    pub prefix: String,
}

/// One fs mapping a package declares, either a single file or a directory.
///
/// The distinction lets [`PackageComposable::contribute`] own the walk-pattern shape: a bare dir
/// path handed to the client walker would be treated as a single file, silently dropping the
/// mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageFsMapping {
    /// A single file at `path` on the host, staged at the same
    /// sandbox-home-relative path.
    File { path: String },
    /// A directory rooted at `path`. The client-side walker stages every descendant file at
    /// `path/<relative-suffix>` in the sandbox. [`Self::path`] here is the directory root, without
    /// the `/**` suffix that [`super::PackageComposable::contribute`] appends.
    Dir { path: String },
}

impl PackageFsMapping {
    /// The underlying host path, without any glob decoration.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::File { path } | Self::Dir { path } => path.as_str(),
        }
    }
}

/// The runtime-env contribution of a single package, ready to feed [`SessionComposer::add`].
///
/// `state_wiring` produces env vars and `fs_mappings` produces attachments. The call site that
/// extracts them from `BuildSpec.attrs` drops `class = 'Credential` entries.
///
/// [`SessionComposer::add`]: boxes::daemon::composer::SessionComposer::add
#[derive(Debug, Clone)]
pub struct PackageComposable {
    package_name: String,
    state_wiring: Vec<StateWiring>,
    fs_mappings: Vec<PackageFsMapping>,
}

impl PackageComposable {
    /// Builds a package composable from a package name and its extracted attr entries. The caller
    /// reads them off `BuildSpec.attrs` and drops `class = 'Credential` mappings.
    #[must_use]
    pub fn new(
        package_name: impl Into<String>,
        state_wiring: Vec<StateWiring>,
        fs_mappings: Vec<PackageFsMapping>,
    ) -> Self {
        Self {
            package_name: package_name.into(),
            state_wiring,
            fs_mappings,
        }
    }

    /// The package's name as it appears in the graph.
    #[must_use]
    pub fn package_name(&self) -> &str {
        &self.package_name
    }
}

impl Composable for PackageComposable {
    /// Materializes one [`ProvenancedVar`] per state-wiring entry and one [`ProvenancedAttachment`] per
    /// fs-mapping entry, each tagged [`Source::Package`]. The `env` closure is unused.
    ///
    /// # Errors
    ///
    /// Returns a [`Composable::Error`] if a mapping's `path` fails [`AttachmentDest`]'s validation
    /// (empty, contains `..`). That is a package-declaration bug, so it surfaces instead of
    /// dropping the entry.
    ///
    /// [`Source::Package`]: boxes::core::source::Source::Package
    fn contribute(
        self,
        _env: &dyn Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Contribution, Error> {
        let source = Source::Package {
            name: self.package_name,
        };
        let mut c = Contribution::new();
        for StateWiring { env_var, prefix } in self.state_wiring {
            let value = format!("/state/{prefix}");
            // `resolve_with` short-circuits for `Specified`, so the env closure is never consulted.
            let resolved = ResolvedVar::resolve_with(env_var, VarValue::specified(value), |_| {
                Err(std::env::VarError::NotPresent)
            })?;
            c.push_var(ProvenancedVar::new(resolved, source.clone()));
        }
        for mapping in self.fs_mappings {
            // A dir source needs a recursive glob (`<dir>/**`), or the client walker returns zero
            // files and the whole mapping vanishes with only a `tracing::warn` in the daemon log.
            // The destination stays the plain path, because per-file dests are computed downstream
            // from the walker's relative suffix and a `<dir>/**` dest would collapse every file to
            // the literal glob string.
            let (source_pattern, dest_path) = match mapping {
                PackageFsMapping::File { path } => (path.clone(), path),
                PackageFsMapping::Dir { path } => {
                    let trimmed = path.trim_end_matches('/').to_owned();
                    let source = format!("{trimmed}/**");
                    (source, trimmed)
                }
            };
            let dest = AttachmentDest::try_new(&dest_path)?;
            c.push_attachment(ProvenancedAttachment::new(
                Attachment::new(source_pattern, dest),
                source.clone(),
            ));
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::core::source::Provenanced;

    #[test]
    fn contribute_maps_state_wiring_to_slash_state_vars() {
        let comp = PackageComposable::new(
            "go",
            vec![
                StateWiring {
                    env_var: "GOCACHE".into(),
                    prefix: "gocache".into(),
                },
                StateWiring {
                    env_var: "GOMODCACHE".into(),
                    prefix: "gomodcache".into(),
                },
            ],
            Vec::new(),
        );

        let env = |_: &str| Err(std::env::VarError::NotPresent);
        let contribution = comp.contribute(&env).expect("contribute succeeds");

        assert_eq!(contribution.vars().len(), 2);
        let expected_source = Source::Package { name: "go".into() };

        let by_name: std::collections::HashMap<_, _> = contribution
            .vars()
            .iter()
            .map(|pv| (pv.var().name(), pv.var().value()))
            .collect();
        assert_eq!(by_name.get("GOCACHE").copied(), Some("/state/gocache"));
        assert_eq!(
            by_name.get("GOMODCACHE").copied(),
            Some("/state/gomodcache")
        );
        for pv in contribution.vars() {
            assert_eq!(pv.source(), &expected_source);
        }
    }

    #[test]
    fn no_state_wiring_yields_empty_contribution() {
        let comp = PackageComposable::new("bash", vec![], vec![]);
        let env = |_: &str| Err(std::env::VarError::NotPresent);
        let contribution = comp.contribute(&env).expect("contribute succeeds");
        assert!(contribution.is_empty());
    }

    #[test]
    fn contribute_maps_fs_mappings_to_attachments() {
        let comp = PackageComposable::new(
            "claude-code",
            Vec::new(),
            vec![
                PackageFsMapping::Dir {
                    path: "~/.claude".to_string(),
                },
                PackageFsMapping::File {
                    path: "~/.config/claude/settings.json".to_string(),
                },
            ],
        );
        let env = |_: &str| Err(std::env::VarError::NotPresent);
        let contribution = comp.contribute(&env).expect("contribute succeeds");

        assert_eq!(contribution.attachments().len(), 2);
        assert!(contribution.vars().is_empty());
        let expected_source = Source::Package {
            name: "claude-code".into(),
        };
        let by_source: std::collections::HashMap<&str, &str> = contribution
            .attachments()
            .iter()
            .map(|pp| {
                (
                    pp.attachment().source(),
                    pp.attachment().dest().as_sandbox_path().as_str(),
                )
            })
            .collect();
        // Sources keep `~/` because expansion happens at gate time. Dests lose it, because
        // `AttachmentDest::try_new` normalizes it out: a literal `~` directory would otherwise land in
        // the sandbox home as `/home/~/.claude/…`.
        assert_eq!(by_source.get("~/.claude/**").copied(), Some(".claude"));
        assert_eq!(
            by_source.get("~/.config/claude/settings.json").copied(),
            Some(".config/claude/settings.json"),
        );
        for pp in contribution.attachments() {
            assert_eq!(pp.source(), &expected_source);
        }
    }

    #[test]
    fn dir_mapping_trims_trailing_slashes() {
        for path in ["~/.claude", "~/.claude/", "~/.claude////"] {
            let comp = PackageComposable::new(
                "pkg",
                Vec::new(),
                vec![PackageFsMapping::Dir {
                    path: path.to_string(),
                }],
            );
            let env = |_: &str| Err(std::env::VarError::NotPresent);
            let contribution = comp.contribute(&env).expect("contribute succeeds");
            let attachment = &contribution.attachments()[0];
            assert_eq!(
                attachment.attachment().source(),
                "~/.claude/**",
                "trailing slashes should collapse before appending /**"
            );
            assert_eq!(
                attachment.attachment().dest().as_sandbox_path().as_str(),
                ".claude",
                "dest should be the trimmed dir path with the leading `~/` stripped \
                 by AttachmentDest::try_new (destinations are already home-relative)",
            );
        }
    }

    #[test]
    fn contribute_does_not_check_cross_source_conflicts() {
        let a = PackageComposable::new(
            "go",
            vec![StateWiring {
                env_var: "GOCACHE".into(),
                prefix: "gocache".into(),
            }],
            Vec::new(),
        );
        let b = PackageComposable::new(
            "go2",
            vec![StateWiring {
                env_var: "GOCACHE".into(),
                prefix: "different".into(),
            }],
            Vec::new(),
        );
        let env = |_: &str| Err(std::env::VarError::NotPresent);
        assert!(a.contribute(&env).is_ok());
        assert!(b.contribute(&env).is_ok());
    }
}
