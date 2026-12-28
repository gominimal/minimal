use std::{fmt, path::PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Execution(#[from] ExecutionError),
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error("{}: I/O error on path {}: {}", .0, .1.display(), .2)]
    IO(&'static str, PathBuf, #[source] std::io::Error),
    /// A step of a run that concerns no path failed: what the run was doing, and the cause.
    #[error("{0}: {1}")]
    Run(&'static str, #[source] std::io::Error),
    #[error(transparent)]
    HardlinkFailed(common::HardlinkError),
    #[error("Mapped files in rootfs are not supported: {}", .0.display())]
    MappedFile(PathBuf),
    /// Post-spawn network wiring ([`Network::attach`](crate::Network::attach)) failed.
    #[error("{0}")]
    Network(#[source] crate::network::NetworkError),
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error("{}", InvocationFailedDisplay { idx, code, reason, stderr, stdout })]
    InvocationFailed {
        idx: usize,
        code: i32,
        reason: String,
        stderr: String,
        /// Last ~4 KiB of stdout, kept for scripts that swallow their stderr.
        stdout: String,
    },
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    NoInit(boxinit::Unavailable),
    #[cfg(target_os = "linux")]
    #[error("Invocation spawn failed: {0}")]
    SpawnFailed(#[source] hakoniwa::Error),
    /// The box launcher does not launch this box as hakoniwa does. The
    /// message holds the refusal's, so the refusal is not a source too.
    #[cfg(target_os = "linux")]
    #[error("{}", launch_refused(.0))]
    LaunchRefused(crate::Refusal),
    #[error("Failed to mount {}: {}", path.display(), msg)]
    MountError { msg: &'static str, path: PathBuf },
    /// The plan needs its own network namespace and this host cannot create one. Falling back
    /// to host networking would void the plan's isolation.
    #[error(
        "this sandbox's network mode requires its own network \
         namespace (only host-net shares the host's), but this host \
         cannot create one"
    )]
    NetworkIsolationUnavailable,
    #[error("Execution cancelled")]
    Cancelled,
    /// The run's spawn hook ([`crate::SpawnHook`]) refused a process it started. The process
    /// was killed, and no later invocation ran.
    #[error("{0}")]
    SpawnRefused(#[source] std::io::Error),
}

struct InvocationFailedDisplay<'a> {
    idx: &'a usize,
    code: &'a i32,
    reason: &'a String,
    stderr: &'a String,
    stdout: &'a String,
}

impl fmt::Display for InvocationFailedDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            idx,
            code,
            reason,
            stderr,
            stdout,
        } = self;
        write!(
            f,
            "Invocation {} failed with exit code {}: {}",
            idx, code, reason
        )?;
        if !stderr.is_empty() {
            write!(f, "\nstderr:\n{}", stderr)?;
        }
        if !stdout.is_empty() {
            write!(f, "\nstdout:\n{}", stdout)?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error(
        "Missing output file: {} in staging directory {}",
        path.display(),
        staging_dir.display()
    )]
    MissingOutput { path: PathBuf, staging_dir: PathBuf },

    #[error("Invalid output glob {pattern}: {e}")]
    InvalidGlob {
        pattern: String,
        #[source]
        e: globset::Error,
    },

    #[error(
        "Symlink {} points outside output directory: {}",
        symlink.display(),
        target.display()
    )]
    ExternalSymlink { symlink: PathBuf, target: PathBuf },
}

/// A refusal of the box launcher's plan, with the word that the switch is
/// on and what runs the box. An attachment the hakoniwa path's box fails on
/// too gets the first and not the second.
#[cfg(target_os = "linux")]
fn launch_refused(refusal: &crate::Refusal) -> String {
    use crate::config::BOX_LAUNCHER_ENV;
    if matches!(refusal, crate::Refusal::AttachmentRefused { .. }) {
        return format!("{BOX_LAUNCHER_ENV}=boxlaunch is set: {refusal}");
    }
    format!(
        "{BOX_LAUNCHER_ENV}=boxlaunch is set: {refusal}. To run this box, run without \
         {BOX_LAUNCHER_ENV}"
    )
}
