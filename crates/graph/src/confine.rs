//! What a package graph loaded on a box's behalf may follow (inbox#1258).
//!
//! The daemon loads a box's package graph from the box's workspace, which the
//! box controls, and from every link its layers name: `[upstream]` and each
//! sideload. A link to a directory on the daemon's machine is followed only
//! beneath the workspace, or, when a repository's layer names it, beneath
//! that repository's checkout. A link to a repository git reaches without the
//! network (a path, `file://`, or a remote helper such as `ext::`) is
//! refused, since cloning one reads whatever that repository leads to (its
//! object alternates, a `.git` file naming another directory). A repository
//! by a network URL is cloned over the network even when its host is this
//! machine (`ssh://localhost/...`, `http://127.0.0.1/...`): that is the
//! daemon fetching a remote with its own credentials, as it does for any
//! network remote, not a read of the daemon's files. A host-side load, where
//! the user chose the project, follows every link as before.

use mfile::LinkConfig;
use std::path::{Component, Path, PathBuf};

use crate::Error;

/// How a graph loaded on a box's behalf treats a link to a directory
/// outside the box's workspace, or to a repository on the daemon's machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LocalLinks {
    /// Refuse it. What every daemon does: the user's host-side policy, the
    /// only place an allowance could come from, does not reach the daemon.
    #[default]
    Refuse,
    /// Follow it, and read the layer it names, as a host-side load does:
    /// nothing of the load is held beneath the workspace or a checkout.
    Follow,
}

/// The box a graph is loaded for: its workspace, and how a link out of it is
/// treated.
#[derive(Debug, Clone)]
pub struct BoxScope {
    root: PathBuf,
    local_links: LocalLinks,
}

/// The directory the daemon trusts that a layer loaded for a box is read
/// beneath ([`decode::Layer::new_within`]), and whose it is. Which one a layer
/// gets follows from the link that named it, never from where the layer is: a
/// repository's checkout stays a repository's checkout wherever the source
/// provider put it, also beneath the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bound {
    /// The box's workspace: the bound of the leaf and of a `dir` the project
    /// names.
    Project(PathBuf),
    /// A repository's checkout: the bound of the layer a `repo` link names
    /// and of a `dir` that layer names.
    Repository(PathBuf),
}

impl Bound {
    /// The directory itself.
    pub(crate) fn path(&self) -> &Path {
        match self {
            Bound::Project(path) | Bound::Repository(path) => path,
        }
    }

    /// The checkout a `dir` named by a layer read beneath this bound is held
    /// to, when the bound is a repository's. An empty path names no
    /// directory, so it holds nothing to a checkout.
    fn checkout(&self) -> Option<&Path> {
        match self {
            Bound::Repository(checkout) if !checkout.as_os_str().is_empty() => Some(checkout),
            _ => None,
        }
    }

    /// The error a layer read beneath this bound
    /// ([`decode::Layer::new_within`]) failed with, as the box is told it. A
    /// layer directory that resolves outside the bound through a symlink is
    /// refused there with the bound as "the layer", a directory of the
    /// daemon's: it is said here as the scope's other refusals say it, the
    /// link under the project or the repository, and why. Any other error is
    /// the layer's own.
    pub(crate) fn refusal_of(&self, err: decode::Error) -> Error {
        match err {
            decode::Error::LinkOutside { link, root } if root == self.path() => {
                let within = match self {
                    Bound::Project(_) => Within::Project,
                    Bound::Repository(_) => Within::Repository,
                };
                let shown = if link.as_os_str().is_empty() {
                    ".".to_string()
                } else {
                    link.display().to_string()
                };
                Error::LinkRefused {
                    link: shown,
                    reason: symlink_reason(within),
                }
            }
            err => Error::Decode(err),
        }
    }
}

/// Where a `dir` link is followed: the box's own project, or the checkout of
/// the repository whose layer names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    Project,
    Repository,
}

impl BoxScope {
    /// A load for the box whose workspace is `root`, a directory the daemon
    /// made and trusts.
    pub fn new(root: PathBuf, local_links: LocalLinks) -> Self {
        Self { root, local_links }
    }

    /// Refuses `link` unless the box may follow it: a directory beneath the
    /// workspace once its `..` is resolved by name, reached through no
    /// symlink, or a repository by a network URL. The refusal names the link
    /// as the layer wrote it and why, and reads nothing at the place it names.
    pub fn check_link(&self, link: &LinkConfig) -> Result<(), Error> {
        self.resolve_link(link).map(|_| ())
    }

    /// Whether this scope follows every local link ([`LocalLinks::Follow`]),
    /// so the load reads its layers as a host-side load does.
    pub(crate) fn follows_local_links(&self) -> bool {
        self.local_links == LocalLinks::Follow
    }

    /// [`Self::check_link`], giving back the link the load follows: a
    /// directory beneath the workspace with its `..` resolved by name
    /// (`.minimal/../pkgs` is `pkgs`), and any other link as it is.
    fn resolve_link(&self, link: &LinkConfig) -> Result<LinkConfig, Error> {
        self.resolve_link_from(link, None)
    }

    /// [`Self::resolve_link`] for a link named by a layer read beneath
    /// `declared_in`, the bound [`Self::bound_for`] gave that layer. When
    /// that bound is a repository's checkout, wherever the checkout is, a
    /// `dir` the layer names is followed beneath the checkout as a `dir` in
    /// the project is beneath the workspace: `..` resolved by name and no
    /// symlink on the way. A relative `dir` was joined onto the declaring
    /// file's directory when the file was read, so a refusal shows it
    /// relative to the checkout, never by the daemon's path to it.
    pub(crate) fn resolve_link_from(
        &self,
        link: &LinkConfig,
        declared_in: Option<&Bound>,
    ) -> Result<LinkConfig, Error> {
        if self.local_links == LocalLinks::Follow {
            return Ok(link.clone());
        }
        match link {
            LinkConfig::Dir { dir } => Ok(LinkConfig::Dir {
                dir: self
                    .resolve_dir(dir, declared_in)?
                    .to_string_lossy()
                    .into_owned(),
            }),
            LinkConfig::Git { repo, .. } => check_remote(repo).map(|()| link.clone()),
        }
    }

    /// The trusted directory the layer at `src` is read beneath
    /// ([`decode::Layer::new_within`]). `link` is the link this scope
    /// resolved to `src`, and `declared_in` the bound of the layer that named
    /// it. The link decides, not where `src` is: a repository's layer is read
    /// beneath its checkout (`src` itself), a `dir` that layer names beneath
    /// the same checkout, and the leaf and a `dir` the project names beneath
    /// the workspace. [`Self::resolve_link_from`] has held such a `dir` beneath
    /// that bound. A scope that follows local links reads every layer as a
    /// host-side load does, and no bound it gives is read.
    pub(crate) fn bound_for(
        &self,
        link: &LinkConfig,
        src: &Path,
        declared_in: Option<&Bound>,
    ) -> Bound {
        match (link, declared_in.and_then(Bound::checkout)) {
            (LinkConfig::Git { .. }, _) => Bound::Repository(src.to_path_buf()),
            (LinkConfig::Dir { .. }, Some(checkout)) => Bound::Repository(checkout.to_path_buf()),
            (LinkConfig::Dir { .. }, None) => Bound::Project(self.root.clone()),
        }
    }

    /// Whether a load for a box may take, and keep, a layer-cache entry for
    /// the layer at `src` read beneath `bound`
    /// ([`crate::LayerCache::get_within`]): only a layer read beneath its own
    /// directory, whose entry depends on nothing but that directory's files,
    /// and never a checkout beneath the workspace, whose files the box can
    /// write.
    pub(crate) fn caches_within(&self, bound: &Bound, src: &Path) -> bool {
        bound.path() == src
            && !matches!(bound, Bound::Repository(checkout) if checkout.starts_with(&self.root))
    }

    fn resolve_dir(&self, dir: &str, declared_in: Option<&Bound>) -> Result<PathBuf, Error> {
        let path = Path::new(dir);
        let refuse = |shown: &Path, reason: String| Error::LinkRefused {
            link: shown.display().to_string(),
            reason,
        };
        // The checkout of the repository whose layer names this link, if the
        // layer comes from one, wherever the checkout is.
        let checkout = declared_in.and_then(Bound::checkout);
        // A relative `dir` was joined onto the declaring file's directory
        // when the file was read: show it under the workspace or the
        // checkout, never by the daemon's path to either.
        // A repository's layer is held to its checkout alone: a `dir` it
        // names in the workspace is refused too, as one anywhere else outside
        // the checkout is. A `dir` that is beneath neither was written as an
        // absolute path: a relative one is beneath the directory of the
        // `minimal.toml` that names it.
        let (base, within, rel) = match checkout {
            Some(checkout) => match path.strip_prefix(checkout) {
                Ok(rel) => (checkout, Within::Repository, rel),
                Err(_) => return Err(refuse(path, absolute_reason(Within::Repository))),
            },
            None => match path.strip_prefix(&self.root) {
                Ok(rel) => (self.root.as_path(), Within::Project, rel),
                Err(_) => return Err(refuse(path, absolute_reason(Within::Project))),
            },
        };
        // `..` is resolved by name, against the directories written before
        // it, and may not climb above the base. Every directory of the
        // result is then checked for a symlink, and the load reads the
        // result, so no name the kernel resolves differently is followed.
        let mut normal = PathBuf::new();
        for component in rel.components() {
            match component {
                Component::Normal(name) => normal.push(name),
                Component::CurDir => {}
                Component::ParentDir if normal.pop() => {}
                _ => {
                    return Err(refuse(
                        rel,
                        format!(
                            "it leads out through `..`. {}",
                            capitalized(&outside_reason(within))
                        ),
                    ));
                }
            }
        }
        let mut at = base.to_path_buf();
        for component in normal.components() {
            at.push(component);
            match std::fs::symlink_metadata(&at) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(refuse(&normal, symlink_reason(within)));
                }
                Ok(_) => {}
                // A directory that does not exist has nothing to read; the
                // load finds no layer there.
                Err(_) => break,
            }
        }
        if normal.as_os_str().is_empty() {
            return Ok(base.to_path_buf());
        }
        Ok(base.join(normal))
    }
}

/// Why a `dir` that leaves the project, or the repository whose layer names
/// it, is refused, and what the person reading it can do.
fn outside_reason(within: Within) -> String {
    match within {
        Within::Project => "a session follows an upstream or sideload directory only inside the \
                            project. Move the directory into the project, or name the layer by \
                            its repository URL."
            .to_string(),
        Within::Repository => "a session follows a directory that a repository's layer names \
                               only inside that repository. The repository must change to name \
                               a directory inside it."
            .to_string(),
    }
}

/// Why a `dir` written as an absolute path is refused. The daemon reads its
/// own copy of the project or the repository, so such a path is never
/// beneath it, also when it names a directory inside the person's project:
/// moving the directory would change nothing, and writing it relative does.
fn absolute_reason(within: Within) -> String {
    match within {
        Within::Project => "it is written as an absolute path. A session follows an upstream or \
                            sideload directory only inside the project, written relative to the \
                            `minimal.toml` that names it. Write the directory that way, or name \
                            the layer by its repository URL."
            .to_string(),
        Within::Repository => "it is written as an absolute path. A session follows a directory \
                               that a repository's layer names only inside that repository, \
                               written relative to the `minimal.toml` that names it. The \
                               repository must change to name the directory that way."
            .to_string(),
    }
}

/// `reason` as a sentence of its own, its first letter a capital.
fn capitalized(reason: &str) -> String {
    let mut chars = reason.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// Why a `dir` reached through a symlink is refused.
fn symlink_reason(within: Within) -> String {
    match within {
        Within::Project => "a directory on its way is a symlink. A session does not follow a \
                            symlink here. Replace the link with the directory itself."
            .to_string(),
        Within::Repository => "a directory on its way is a symlink. A session does not follow a \
                               symlink here. The repository must replace the link with the \
                               directory itself."
            .to_string(),
    }
}

fn check_remote(repo: &str) -> Result<(), Error> {
    if is_local_remote(repo) {
        return Err(Error::LinkRefused {
            link: decode::without_credentials(repo),
            reason: "a session clones a repository only from an https, http, ssh or git URL. \
                     Name the repository by such a URL."
                .to_string(),
        });
    }
    Ok(())
}

/// Whether git would take `url` as a repository on this machine, or hand it
/// to a transport other than the network ones (https, http, ssh, git), rather
/// than fetch it over the network. Mirrors git's own reading of a remote:
/// `<scheme>://...` by its scheme, `<transport>::<address>` as a remote
/// helper when `<transport>` is the remote's leading run of URL scheme
/// characters, `[user@]host:path` (a colon before any slash) as ssh, and
/// anything else as a local path.
fn is_local_remote(url: &str) -> bool {
    if let Some((scheme, _)) = url.split_once("://") {
        return !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "ssh" | "git" | "git+ssh" | "ssh+git"
        );
    }
    if names_a_remote_helper(url) {
        return true;
    }
    match (url.find(':'), url.find('/')) {
        (Some(colon), Some(slash)) => slash < colon,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Whether git hands `url` to a remote helper: its leading run of URL
/// scheme characters (a letter or digit, then letters, digits, `+`, `-`
/// and `.`), empty or not, is followed by `::`. A `::` further on, as in
/// a bracketed IPv6 host (`git@[2001:db8::1]:pkgs.git`), is not one.
fn names_a_remote_helper(url: &str) -> bool {
    let transport = url
        .char_indices()
        .find(|&(i, c)| !(c.is_ascii_alphanumeric() || (i > 0 && matches!(c, '+' | '-' | '.'))))
        .map_or(url.len(), |(i, _)| i);
    url[transport..].starts_with("::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_remotes_are_not_local() {
        for url in [
            "https://github.com/gominimal/pkgs",
            "HTTPS://github.com/gominimal/pkgs",
            "http://example.com/r.git",
            "ssh://git@example.com/r.git",
            "git://example.com/r.git",
            "git+ssh://example.com/r.git",
            "git@github.com:gominimal/pkgs.git",
            "example.com:r.git",
            // A loopback host is still reached over the network (see the
            // module docs).
            "ssh://localhost/srv/repos/pkgs",
            "localhost:/srv/repos/pkgs",
            "http://127.0.0.1:8080/pkgs.git",
            // A `::` that does not follow the leading scheme characters is
            // not a remote helper: a bracketed IPv6 host is ssh.
            "git@[2001:db8::1]:pkgs.git",
            "[2001:db8::1]:pkgs.git",
        ] {
            assert!(!is_local_remote(url), "{url}");
        }
    }

    #[test]
    fn local_and_helper_remotes_are_local() {
        for url in [
            "/srv/repos/pkgs",
            "../pkgs",
            "./pkgs",
            "pkgs",
            "~/pkgs",
            "file:///srv/repos/pkgs",
            "FILE:///srv/repos/pkgs",
            "ext::sh -c true",
            "fd::3",
            "https::example.com/r.git",
            "a+b.c-d::x",
            "1x::y",
            "::x",
            "./a:b",
        ] {
            assert!(is_local_remote(url), "{url}");
        }
    }

    fn scope(root: &Path) -> BoxScope {
        BoxScope::new(root.to_path_buf(), LocalLinks::Refuse)
    }

    fn dir(path: &Path) -> LinkConfig {
        LinkConfig::Dir {
            dir: path.to_str().unwrap().to_string(),
        }
    }

    fn repository(checkout: &Path) -> Bound {
        Bound::Repository(checkout.to_path_buf())
    }

    fn refusal(err: Error) -> (String, String) {
        match err {
            Error::LinkRefused { link, reason } => (link, reason),
            other => panic!("not a link refusal: {other:?}"),
        }
    }

    #[test]
    fn a_directory_inside_the_workspace_is_followed() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("vendor").join("pkgs")).unwrap();

        scope(ws.path())
            .check_link(&dir(&ws.path().join("vendor").join("pkgs")))
            .unwrap();
        scope(ws.path()).check_link(&dir(ws.path())).unwrap();
    }

    #[test]
    fn a_directory_outside_the_workspace_is_refused_as_written() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let (link, reason) = refusal(
            scope(ws.path())
                .check_link(&dir(outside.path()))
                .unwrap_err(),
        );

        assert_eq!(link, outside.path().display().to_string());
        assert!(reason.contains("only inside the project"), "{reason}");
    }

    #[test]
    fn a_directory_reached_through_dot_dot_is_refused() {
        let ws = tempfile::tempdir().unwrap();

        let (link, reason) = refusal(
            scope(ws.path())
                .check_link(&dir(&ws.path().join("..").join("pkgs")))
                .unwrap_err(),
        );

        assert_eq!(link, Path::new("..").join("pkgs").display().to_string());
        assert!(reason.contains("`..`"), "{reason}");
    }

    #[test]
    fn dot_dot_that_stays_inside_the_workspace_is_resolved_by_name() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join(".minimal")).unwrap();
        std::fs::create_dir_all(ws.path().join("pkgs")).unwrap();

        let resolved = scope(ws.path())
            .resolve_link(&dir(&ws.path().join(".minimal").join("..").join("pkgs")))
            .unwrap();

        assert_eq!(resolved, dir(&ws.path().join("pkgs")));
        assert_eq!(
            scope(ws.path()).resolve_link(&dir(ws.path())).unwrap(),
            dir(ws.path()),
            "the workspace itself resolves to itself"
        );
    }

    #[test]
    fn dot_dot_that_climbs_out_of_the_workspace_is_refused() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join(".minimal")).unwrap();
        let written = Path::new(".minimal").join("..").join("..").join("outside");

        let (link, reason) = refusal(
            scope(ws.path())
                .check_link(&dir(&ws.path().join(&written)))
                .unwrap_err(),
        );

        assert_eq!(link, written.display().to_string());
        assert!(reason.contains("`..`"), "{reason}");
    }

    /// The symlink check runs on the resolved path: `a/../pkgs` where
    /// `pkgs` is a link out is refused.
    #[test]
    fn a_resolved_directory_that_is_a_symlink_is_refused() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("a")).unwrap();
        std::os::unix::fs::symlink(outside.path(), ws.path().join("pkgs")).unwrap();

        let (link, reason) = refusal(
            scope(ws.path())
                .check_link(&dir(&ws.path().join("a").join("..").join("pkgs")))
                .unwrap_err(),
        );

        assert_eq!(link, "pkgs");
        assert!(reason.contains("symlink"), "{reason}");
    }

    #[test]
    fn a_directory_reached_through_a_symlink_is_refused() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), ws.path().join("vendor")).unwrap();

        let (link, reason) = refusal(
            scope(ws.path())
                .check_link(&dir(&ws.path().join("vendor").join("pkgs")))
                .unwrap_err(),
        );

        assert_eq!(link, Path::new("vendor").join("pkgs").display().to_string());
        assert!(reason.contains("symlink"), "{reason}");
    }

    #[test]
    fn a_local_repository_is_refused_and_a_network_one_followed() {
        let ws = tempfile::tempdir().unwrap();
        let git = |repo: &str| LinkConfig::Git {
            repo: repo.to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };

        let (link, reason) = refusal(
            scope(ws.path())
                .check_link(&git("file:///srv/pkgs"))
                .unwrap_err(),
        );
        assert_eq!(link, "file:///srv/pkgs");
        assert!(
            reason.contains("only from an https, http, ssh or git URL"),
            "{reason}"
        );
        scope(ws.path())
            .check_link(&git("https://github.com/gominimal/pkgs"))
            .unwrap();
    }

    /// A `dir` named by a layer read beneath a repository's checkout is
    /// followed beneath that checkout, and the layer it leads to is read
    /// beneath the checkout too.
    #[test]
    fn a_directory_in_the_declaring_repository_is_followed() {
        let ws = tempfile::tempdir().unwrap();
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("extras")).unwrap();
        let link = dir(&checkout.path().join(".minimal").join("..").join("extras"));

        let resolved = scope(ws.path())
            .resolve_link_from(&link, Some(&repository(checkout.path())))
            .unwrap();

        let extras = checkout.path().join("extras");
        assert_eq!(resolved, dir(&extras));
        assert_eq!(
            scope(ws.path()).bound_for(&resolved, &extras, Some(&repository(checkout.path()))),
            repository(checkout.path())
        );
        // Named by a layer in the workspace, the same directory is refused.
        let (_, reason) = refusal(scope(ws.path()).check_link(&link).unwrap_err());
        assert!(reason.contains("only inside the project"), "{reason}");
    }

    #[test]
    fn a_directory_that_climbs_out_of_the_declaring_repository_is_refused() {
        let ws = tempfile::tempdir().unwrap();
        let checkout = tempfile::tempdir().unwrap();

        let (link, reason) = refusal(
            scope(ws.path())
                .resolve_link_from(
                    &dir(&checkout.path().join("..").join("elsewhere")),
                    Some(&repository(checkout.path())),
                )
                .unwrap_err(),
        );

        assert_eq!(
            link,
            Path::new("..").join("elsewhere").display().to_string()
        );
        assert!(reason.contains("`..`"), "{reason}");
        assert!(reason.contains("The repository must change"), "{reason}");
    }

    /// A repository's layer is held to its checkout: a directory in the
    /// box's workspace that it names is refused as one outside the
    /// repository, though the project itself may name that directory.
    #[test]
    fn a_directory_in_the_workspace_named_by_a_repository_is_refused() {
        let ws = tempfile::tempdir().unwrap();
        let checkout = tempfile::tempdir().unwrap();
        let private = ws.path().join("private-layer");
        std::fs::create_dir_all(&private).unwrap();

        let (link, reason) = refusal(
            scope(ws.path())
                .resolve_link_from(&dir(&private), Some(&repository(checkout.path())))
                .unwrap_err(),
        );

        assert_eq!(link, private.display().to_string());
        assert!(reason.contains("only inside that repository"), "{reason}");
        // The negative control: named by the project, the directory is followed.
        scope(ws.path()).check_link(&dir(&private)).unwrap();
    }

    /// The link that names a layer decides its bound, not where the layer
    /// is: a checkout a source provider put beneath the workspace is still
    /// the repository's bound, and a `dir` its layer names elsewhere in the
    /// workspace is refused as one outside the repository.
    #[test]
    fn a_checkout_beneath_the_workspace_is_bound_as_a_repository() {
        let ws = tempfile::tempdir().unwrap();
        let checkout = ws.path().join("checkout");
        let private = ws.path().join("private-layer");
        std::fs::create_dir_all(checkout.join("extras")).unwrap();
        std::fs::create_dir_all(&private).unwrap();
        let git = LinkConfig::Git {
            repo: "https://example.com/pkgs.git".to_string(),
            branch: None,
            locked_commit: Some("abc123".to_string()),
        };

        let bound = scope(ws.path()).bound_for(&git, &checkout, None);
        assert_eq!(bound, repository(&checkout));

        let (link, reason) = refusal(
            scope(ws.path())
                .resolve_link_from(
                    &dir(&checkout.join("..").join("private-layer")),
                    Some(&bound),
                )
                .unwrap_err(),
        );
        assert_eq!(
            link,
            Path::new("..").join("private-layer").display().to_string()
        );
        assert!(reason.contains("only inside that repository"), "{reason}");

        let extras = checkout.join("extras");
        let resolved = scope(ws.path())
            .resolve_link_from(&dir(&extras), Some(&bound))
            .unwrap();
        assert_eq!(resolved, dir(&extras));
        assert_eq!(
            scope(ws.path()).bound_for(&resolved, &extras, Some(&bound)),
            bound
        );
        // Read beneath its own directory inside the workspace, the
        // repository's layer is neither taken from the cache nor kept in it.
        assert!(!scope(ws.path()).caches_within(&bound, &checkout));
        // The negative control: named by the project, the directory beside
        // the checkout is followed, and the project's bound is the workspace.
        scope(ws.path()).check_link(&dir(&private)).unwrap();
        assert_eq!(
            scope(ws.path()).bound_for(&dir(&private), &private, None),
            Bound::Project(ws.path().to_path_buf())
        );
    }

    /// A layer directory that decode refuses as leading outside its bound is
    /// told to the box by the link and why, never by the bound, the daemon's
    /// own path to the workspace or the checkout; a checkout beneath the
    /// workspace is still told as a repository's.
    #[test]
    fn a_layer_outside_its_bound_is_refused_without_the_daemon_path() {
        let ws = tempfile::tempdir().unwrap();
        let checkout = tempfile::tempdir().unwrap();
        let inner = ws.path().join("checkout");
        let outside = |link: &str, root: &Path| decode::Error::LinkOutside {
            link: PathBuf::from(link),
            root: root.to_path_buf(),
        };
        let project = Bound::Project(ws.path().to_path_buf());
        let repository = Bound::Repository(checkout.path().to_path_buf());
        let beneath = Bound::Repository(inner.clone());

        let (link, reason) = refusal(project.refusal_of(outside("pkgs", ws.path())));
        assert_eq!(link, "pkgs");
        assert_eq!(reason, symlink_reason(Within::Project));

        let (link, reason) = refusal(repository.refusal_of(outside("", checkout.path())));
        assert_eq!(link, ".");
        assert_eq!(reason, symlink_reason(Within::Repository));
        assert!(reason.contains("The repository must"), "{reason}");

        let (link, reason) = refusal(beneath.refusal_of(outside("layer", &inner)));
        assert_eq!(link, "layer");
        assert_eq!(reason, symlink_reason(Within::Repository));

        for (bound, link) in [(&project, "pkgs"), (&repository, ""), (&beneath, "layer")] {
            let (link, reason) = refusal(bound.refusal_of(outside(link, bound.path())));
            for path in [ws.path(), checkout.path()] {
                let path = path.display().to_string();
                assert!(
                    !link.contains(&path) && !reason.contains(&path),
                    "{link}: {reason}"
                );
            }
        }

        // An entry file that leads out of the layer itself is decode's own
        // refusal, named by the layer's directory: it is left as it is.
        let layer = ws.path().join("pkgs");
        let err = project.refusal_of(outside("build.ncl", &layer));
        assert!(
            matches!(&err, Error::Decode(decode::Error::LinkOutside { root, .. }) if *root == layer),
            "{err:?}"
        );
    }

    /// Every reason is whole sentences, one fact each: none joins two with
    /// a semicolon.
    #[test]
    fn refusal_reasons_join_no_facts_with_a_semicolon() {
        for within in [Within::Project, Within::Repository] {
            for reason in [
                outside_reason(within),
                absolute_reason(within),
                symlink_reason(within),
            ] {
                assert!(!reason.contains(';'), "{reason}");
                assert!(reason.ends_with('.'), "{reason}");
            }
        }
    }

    #[test]
    fn follow_accepts_every_link() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let follow = BoxScope::new(ws.path().to_path_buf(), LocalLinks::Follow);

        follow.check_link(&dir(outside.path())).unwrap();
        follow
            .check_link(&LinkConfig::Git {
                repo: "/srv/pkgs".to_string(),
                branch: None,
                locked_commit: Some("abc123".to_string()),
            })
            .unwrap();
    }
}
