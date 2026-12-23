//! A sandbox for the git commands the daemon runs on a box's repository.
//!
//! [`OwnGitDir`](super::git_dir::OwnGitDir) keeps git from starting a program the box names. It does
//! not choose the files: the box owns its workspace, and can put a link in place of `.git`, or of
//! any directory in it, while git runs. So git runs where such a link leads to nothing of the
//! host's: it sees the workspace, its own git directory and the host's programs, read-only.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::git_dir::OwnGitDir;
use super::*;

/// Where the sandbox has the box's workspace: the path the box itself has it at.
pub(super) const WORK_TREE: &str = "/workbench";

/// Where the sandbox has the daemon's git directory.
pub(super) const OWN_GIT_DIR: &str = "/own-git";

/// The host paths git, its shell and the hooks' programs are read from.
#[cfg(target_os = "linux")]
const PROGRAMS: [&str; 5] = ["/usr", "/bin", "/lib", "/lib64", "/nix/store"];

/// What the sandbox takes from the daemon.
#[derive(Debug, Clone)]
pub(super) struct Host {
    /// The directory that holds the files of running sandboxes.
    pub(super) base: PathBuf,
    pub(super) daemon_id: Option<String>,
}

/// An [`Exec`] that runs one shell command line on a box's workspace, in a sandbox.
#[derive(Debug)]
pub(super) struct GitExec {
    pub(super) argv: &'static str,
    pub(super) work_tree: PathBuf,
    /// `None` for a command that makes the repository.
    pub(super) own: Option<OwnGitDir>,
    pub(super) host: Host,
}

impl Exec for GitExec {
    type Process = GitProcess;

    // The process is not in the box, so the destroy's host teardown does not stop it.
    const ENDED_BY_BOX_DESTROY: bool = false;

    /// One program: input it leaves unread after closing its stdin has no other reader.
    fn unread_stdin(&self) -> UnreadStdin {
        UnreadStdin::Discard
    }

    fn exec(self, _box_handle: BoxHandle) -> BoxStream<'static, io::Result<Self::Process>> {
        stream::once(self.start()).boxed()
    }
}

impl GitExec {
    fn env(&self) -> BTreeMap<String, String> {
        let mut env = self.own.as_ref().map(OwnGitDir::env).unwrap_or_default();
        // The default names a locale the host may not have.
        env.insert("LC_ALL".to_owned(), "C".to_owned());
        env
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn start(self) -> io::Result<GitProcess> {
        use sandbox::network::NetPlan;

        let env = self.env();
        let home = TempDir::new()?;
        let own = self.own.as_ref().map(|own| common::FsMapping {
            host_path: own.path().to_string_lossy().into_owned(),
            sandbox_path: Some(OWN_GIT_DIR.to_owned()),
            ..Default::default()
        });
        let config = sandbox::config::Config::new("git")
            .with_session_dirs_mapped(
                home.path().to_owned(),
                self.work_tree,
                own.into_iter().collect(),
            )
            .with_read_only_host_paths(PROGRAMS.map(PathBuf::from))
            .with_dns(false)
            .with_plan(NetPlan::none());
        let config = match self.host.daemon_id {
            Some(id) => config.with_daemon_id(id),
            None => config,
        };
        let mut sandbox = config
            .build(&self.host.base, ())
            .await
            .map_err(io::Error::other)?;
        let planned = sandbox.plan_launch().await.map_err(io::Error::other)?;
        let mut child = {
            let container = sandbox
                .new_container(planned.plan())
                .map_err(io::Error::other)?;
            let mut command = sandbox
                .command(&container, "/bin/sh", ["-c", self.argv], &env)
                .map_err(io::Error::other)?;
            command.stdin(hakoniwa::Stdio::MakePipe);
            command.stdout(hakoniwa::Stdio::MakePipe);
            command.stderr(hakoniwa::Stdio::MakePipe);
            // The process dies with the thread that forks it, and this one never ends.
            sandbox::forker::on_fork_thread(move || command.spawn()).map_err(io::Error::other)?
        };
        let stdio = pipes(&mut child);
        let mut process = GitProcess {
            child,
            ended: None,
            failure: None,
            stdio: None,
            _network: None,
            _sandbox: sandbox,
            _home: home,
            _own: self.own,
        };
        process.stdio = Some(stdio?);
        process._network = planned
            .attach_child(&mut process.child, || ())
            .await
            .map_err(io::Error::other)?;
        Ok(process)
    }

    /// The daemon runs boxes only on Linux.
    #[cfg(not(target_os = "linux"))]
    pub(super) async fn start(self) -> io::Result<GitProcess> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// The daemon's ends of the pipes of `child`.
#[cfg(target_os = "linux")]
fn pipes(child: &mut hakoniwa::Child) -> io::Result<Pipes> {
    use std::os::fd::OwnedFd;
    let missing = || io::Error::other("the process has no pipe");
    let stdin = OwnedFd::from(child.stdin.take().ok_or_else(missing)?);
    let stdout = OwnedFd::from(child.stdout.take().ok_or_else(missing)?);
    let stderr = OwnedFd::from(child.stderr.take().ok_or_else(missing)?);
    Ok((
        PipeSender::from_owned_fd(stdin)?,
        PipeReceiver::from_owned_fd(stdout)?,
        PipeReceiver::from_owned_fd(stderr)?,
    ))
}

use tokio::net::unix::pipe::{Receiver as PipeReceiver, Sender as PipeSender};

type Pipes = (PipeSender, PipeReceiver, PipeReceiver);

/// The [`Process`] of a [`GitExec`]. A drop ends it.
pub(super) struct GitProcess {
    #[cfg(target_os = "linux")]
    child: hakoniwa::Child,
    /// The exit code, once the process has ended.
    ended: Option<Option<i32>>,
    /// Why there is no exit code.
    failure: Option<String>,
    stdio: Option<Pipes>,
    #[cfg(target_os = "linux")]
    _network: Option<Box<dyn sandbox::network::NetGuard>>,
    // The directories the process uses, removed after it has ended.
    #[cfg(target_os = "linux")]
    _sandbox: sandbox::Sandbox<()>,
    _home: TempDir,
    _own: Option<OwnGitDir>,
}

/// How often a wait looks for the end of the process.
const POLL: std::time::Duration = std::time::Duration::from_millis(10);

impl GitProcess {
    #[cfg(target_os = "linux")]
    fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
        if self.ended.is_none() {
            let ended = self.child.try_wait().map_err(io::Error::other)?;
            self.ended = ended.map(|status| {
                if status.exit_code.is_none() {
                    // The sandbox did not start the program, or a signal ended it.
                    tracing::warn!(reason = %status.reason, "a git process has no exit code");
                    self.failure = Some(status.reason);
                }
                status.exit_code
            });
        }
        Ok(self.ended)
    }

    #[cfg(not(target_os = "linux"))]
    fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
        Ok(self.ended)
    }

    /// Runs the process to its end with nothing on its stdin, and returns its exit code and what it
    /// wrote.
    pub(super) async fn output(mut self) -> io::Result<(Option<i32>, String)> {
        let mut said = Vec::new();
        if let Some((stdin, mut stdout, mut stderr)) = self.take_stdio() {
            drop(stdin);
            let mut errors = Vec::new();
            tokio::try_join!(
                stdout.read_to_end(&mut said),
                stderr.read_to_end(&mut errors)
            )?;
            said.append(&mut errors);
        }
        let code = self.wait().await?;
        if let Some(reason) = self.failure.take() {
            return Err(io::Error::other(reason));
        }
        Ok((code, String::from_utf8_lossy(&said).into_owned()))
    }
}

impl Process for GitProcess {
    type Stdin = PipeSender;
    type Stdout = PipeReceiver;
    type Stderr = PipeReceiver;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        self.stdio.take()
    }

    async fn wait(&mut self) -> io::Result<Option<i32>> {
        loop {
            if let Some(code) = self.try_wait()? {
                return Ok(code);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    fn start_kill(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.try_wait()?.is_none() {
            self.child.kill().map_err(io::Error::other)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for GitProcess {
    /// A [`hakoniwa::Child`] does not end when dropped.
    fn drop(&mut self) {
        if matches!(self.try_wait(), Ok(Some(_))) {
            return;
        }
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "killing a git process");
        }
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "reaping a git process");
        }
    }
}

/// Makes the repository of a workspace that has none.
pub(super) async fn init(work_tree: &Path, host: Host) -> io::Result<()> {
    let init = GitExec {
        argv: "exec git init",
        work_tree: work_tree.to_owned(),
        own: None,
        host,
    };
    match init.start().await?.output().await? {
        (Some(0), _) => Ok(()),
        (code, said) => Err(io::Error::other(format!(
            "git init ended with {code:?}: {}",
            said.trim()
        ))),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// The workspace, and a directory of the host's beside it.
    async fn run(
        argv: &'static str,
        prepare: impl FnOnce(&Path, &Path),
    ) -> Option<(TempDir, String)> {
        if let Some(reason) = sandbox::user_namespaces_restriction() {
            eprintln!("skipping: this host cannot start a sandbox: {reason}");
            return None;
        }
        // Not in `/tmp`: a sandbox in a sandbox cannot make a `nodev` mount read-only.
        let tmp = TempDir::new_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (work_tree, outside) = (tmp.path().join("box"), tmp.path().join("outside"));
        std::fs::create_dir(&work_tree).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let host = Host {
            base: tmp.path().join("run"),
            daemon_id: None,
        };
        init(&work_tree, host.clone()).await.unwrap();
        let own = OwnGitDir::create_for_sandbox(&work_tree).unwrap();
        prepare(&work_tree, &outside);
        let git = GitExec {
            argv,
            work_tree,
            own: Some(own),
            host,
        };
        let (_, said) = git.start().await.unwrap().output().await.unwrap();
        Some((tmp, said))
    }

    #[tokio::test]
    async fn git_reads_and_writes_the_workspace_through_its_own_directory() {
        let argv = "echo text | git --git-dir=\"$OWN_GIT_DIR\" hash-object -w --stdin";
        let Some((tmp, said)) = run(argv, |_, _| ()).await else {
            return;
        };
        let (dir, file) = said
            .trim()
            .split_at_checked(2)
            .unwrap_or_else(|| panic!("{said}"));
        let object = tmp.path().join("box/.git/objects").join(dir).join(file);
        assert!(object.is_file(), "{said}");
    }

    #[tokio::test]
    async fn a_link_the_box_puts_in_its_git_directory_leads_nowhere_on_the_host() {
        for name in [".git", ".git/objects"] {
            let argv = "echo text | git --git-dir=\"$OWN_GIT_DIR\" hash-object -w --stdin; \
                        cat \"$BOX_WORK_TREE/link/secret\"";
            let ran = run(argv, |work_tree, outside| {
                std::fs::write(outside.join("secret"), "of the host").unwrap();
                std::fs::create_dir(outside.join("objects")).unwrap();
                let swapped = work_tree.join(name);
                std::fs::rename(&swapped, work_tree.join("moved")).unwrap();
                std::os::unix::fs::symlink(outside, &swapped).unwrap();
                std::os::unix::fs::symlink(outside, work_tree.join("link")).unwrap();
            })
            .await;
            let Some((tmp, said)) = ran else {
                return;
            };
            assert!(!said.contains("of the host"), "{name}: {said}");
            let outside = tmp.path().join("outside");
            let left: Vec<_> = std::fs::read_dir(&outside)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(left.len(), 2, "{name}: {left:?}");
            let objects = std::fs::read_dir(outside.join("objects")).unwrap().count();
            assert_eq!(objects, 0, "{name}: {said}");
        }
    }
}
