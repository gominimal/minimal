//! What a package graph loaded on a box's behalf may follow (inbox#1258).
//!
//! The daemon loads a box's package graph from the box's workspace, which the
//! box controls, and from every link its layers name: `[upstream]` and each
//! sideload. A link to a directory on the daemon's machine is followed only
//! beneath the workspace, and a link to a repository git reaches without the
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
    /// Follow it, as a host-side load does.
    Follow,
}

/// The box a graph is loaded for: its workspace, the leaf layer, and how a
/// link out of it is treated.
#[derive(Debug, Clone)]
pub struct BoxScope {
    root: PathBuf,
    local_links: LocalLinks,
}

impl BoxScope {
    /// A load for the box whose workspace is `root`, a directory the daemon
    /// made and trusts.
    pub fn new(root: PathBuf, local_links: LocalLinks) -> Self {
        Self { root, local_links }
    }

    /// The box's workspace.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Refuses `link` unless the box may follow it: a directory beneath the
    /// workspace once its `..` is resolved by name, reached through no
    /// symlink, or a repository
    /// by a network URL. The refusal names the link as the layer wrote it
    /// and why, and reads nothing at the place it names.
    pub fn check_link(&self, link: &LinkConfig) -> Result<(), Error> {
        self.resolve_link(link).map(|_| ())
    }

    /// [`Self::check_link`], giving back the link the load follows: a
    /// directory beneath the workspace with its `..` resolved by name
    /// (`.minimal/../pkgs` is `pkgs`), and any other link as it is.
    pub fn resolve_link(&self, link: &LinkConfig) -> Result<LinkConfig, Error> {
        self.resolve_link_from(link, None)
    }

    /// [`Self::resolve_link`] for a link named by the layer read from
    /// `declared_in` (a checkout, or a directory the scope followed): a
    /// relative `dir` was joined onto that layer's directory when its file
    /// was read, and a refusal shows it relative to that directory again, as
    /// the layer wrote it, rather than the daemon's own path to the layer.
    pub fn resolve_link_from(
        &self,
        link: &LinkConfig,
        declared_in: Option<&Path>,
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

    /// The trusted directory a layer at `dir` (resolved from a link this
    /// scope accepted) is read beneath: the workspace for a directory in it,
    /// else `dir` itself (a checkout the daemon made, or a directory the
    /// scope follows).
    pub fn bound_for<'a>(&'a self, dir: &'a Path) -> &'a Path {
        if dir.starts_with(&self.root) {
            &self.root
        } else {
            dir
        }
    }

    fn resolve_dir(&self, dir: &str, declared_in: Option<&Path>) -> Result<PathBuf, Error> {
        let path = Path::new(dir);
        let refuse = |shown: &Path, reason: &str| Error::LinkRefused {
            link: shown.display().to_string(),
            reason: reason.to_string(),
        };
        // A relative `dir` was joined onto the declaring file's directory
        // when the file was read: show it under the workspace, or under the
        // layer outside it that declared it, never by the daemon's path to
        // that layer.
        let Ok(rel) = path.strip_prefix(&self.root) else {
            let shown = declared_in
                .filter(|layer| !layer.as_os_str().is_empty())
                .and_then(|layer| path.strip_prefix(layer).ok())
                .unwrap_or(path);
            return Err(refuse(
                shown,
                "a session follows an upstream or sideload directory only inside the \
                 project; move it into the project, or name the layer by its repository URL",
            ));
        };
        // `..` is resolved by name, against the directories written before
        // it, and may not climb above the workspace. Every directory of the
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
                        "it leads out of the project through `..`, and a session follows an \
                         upstream or sideload directory only inside the project",
                    ));
                }
            }
        }
        let mut at = self.root.clone();
        for component in normal.components() {
            at.push(component);
            match std::fs::symlink_metadata(&at) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(refuse(
                        &normal,
                        "a directory on its way is a symlink, which a session does not \
                         follow; replace the link with the directory itself",
                    ));
                }
                Ok(_) => {}
                // A directory that does not exist has nothing to read; the
                // load finds no layer there.
                Err(_) => break,
            }
        }
        if normal.as_os_str().is_empty() {
            return Ok(self.root.clone());
        }
        Ok(self.root.join(normal))
    }
}

fn check_remote(repo: &str) -> Result<(), Error> {
    if is_local_remote(repo) {
        return Err(Error::LinkRefused {
            link: decode::without_credentials(repo),
            reason: "it names a repository on this machine, which a session does not clone; \
                     name the repository by a network URL (https, ssh or git)"
                .to_string(),
        });
    }
    Ok(())
}

/// Whether git would take `url` as a repository on this machine, or hand it
/// to a transport other than the network ones (https, http, ssh, git), rather
/// than fetch it over the network. Mirrors git's own reading of a remote:
/// `<scheme>://...` by its scheme, `<transport>::<address>` as a remote
/// helper, `[user@]host:path` (a colon before any slash) as ssh, and
/// anything else as a local path.
pub fn is_local_remote(url: &str) -> bool {
    if let Some((scheme, _)) = url.split_once("://") {
        return !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "ssh" | "git" | "git+ssh" | "ssh+git"
        );
    }
    if url.contains("::") {
        return true;
    }
    match (url.find(':'), url.find('/')) {
        (Some(colon), Some(slash)) => slash < colon,
        (Some(_), None) => false,
        (None, _) => true,
    }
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
        assert!(reason.contains("repository on this machine"), "{reason}");
        scope(ws.path())
            .check_link(&git("https://github.com/gominimal/pkgs"))
            .unwrap();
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
