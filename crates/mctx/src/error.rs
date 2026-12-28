use std::path::PathBuf;
use std::{env, fmt};

use common::SpecOrigin;
use graph::{Graph, PlanErr};

/// The errors possible when driving top-level minimal APIs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("config error: {0}")]
    Config(#[from] super::ConfigError),
    #[error("{} I/O error at path {}: {}", .0, .1.display(), .2)]
    IO(&'static str, PathBuf, #[source] std::io::Error),
    #[error("invalid TOML: {0}")]
    Format(#[source] toml::de::Error),
    // Every mfile error's Display already prints its cause, so this variant returns no `source()`
    // and a chain printer such as `{:#}` shows each cause once.
    #[error("{prefix}: {0}", prefix = mfile::MFILE_NAME)]
    MFile(mfile::Error),
    #[error("{}", GraphDisplay(.0))]
    Graph(Box<graph::Error>),

    #[error("{}", PlanDisplay(.0))]
    Plan(Box<(Graph, PlanErr)>),
    #[error(
        "{}",
        ExecutionDisplay {
            idx,
            code,
            reason,
            stderr,
            stdout
        }
    )]
    Execution {
        idx: usize,
        code: i32,
        reason: String,
        stderr: String,
        /// Last ~4 KiB of stdout. Build scripts that redirect stderr away
        /// (`pip install ... 2>/dev/null || true`) leave the diagnostic only on stdout.
        stdout: String,
    },

    #[error("{0}")]
    Other(anyhow::Error),
}

impl Error {
    /// Writes a human-friendly error to the given terminal or buffer.
    pub fn report_to(&self, writer: &mut dyn codespan_reporting::term::termcolor::WriteColor) {
        match self {
            Error::Plan(b) => {
                let (graph, err) = b.as_ref();
                match err {
                    PlanErr::Cycles(cycles) => {
                        writeln!(
                            writer,
                            "Planning failed: unable to progress with unresolvable dependency cycles"
                        ).unwrap();
                        writeln!(writer, "Cycles:").unwrap();
                        for c in cycles {
                            writeln!(
                                writer,
                                "\t{}",
                                c.iter()
                                    .map(|bsr| graph.get(bsr).unwrap().name.clone())
                                    .collect::<Vec<_>>()
                                    .join(" -> "),
                            )
                            .unwrap()
                        }
                    }
                }
            }
            Error::Graph(e) => match &**e {
                graph::Error::UpstreamNotPinned {
                    upstream,
                    at_layer: SpecOrigin::LocalDir { absolute, .. },
                } if env::current_dir()
                    .map(|d| absolute.starts_with(d))
                    .unwrap_or(false) =>
                {
                    writeln!(writer, "Error: upstream defined but not pinned to a commit").unwrap();
                    writeln!(writer).unwrap();
                    writeln!(writer, "> minimal.toml").unwrap();
                    writeln!(writer, "[upstream]").unwrap();
                    writeln!(writer, "repo = \"{}\"", upstream).unwrap();
                    writeln!(
                        writer,
                        "locked_commit = <pinned commit hash>\t# missing field"
                    )
                    .unwrap();
                    writeln!(writer).unwrap();
                    writeln!(writer, "help: try running `minimal update`").unwrap();
                }
                _ => e.report_to(writer),
            },
            _ => writeln!(writer, "{}", self).unwrap(),
        }
    }
    pub fn report_to_stderr(&self) {
        common::report_to_stderr(|w| self.report_to(w));
    }
}

/// Renders [`Error::Graph`]'s codespan diagnostic into a single line.
struct GraphDisplay<'a>(&'a graph::Error);

impl fmt::Display for GraphDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never format with `{:?}`: `graph::Error`'s `Decode(Nickel(..))` variant carries a
        // codespan `Files` index with every loaded source file embedded, so Debug floods the
        // output with the Nickel stdlib and every other file in the chain.
        use codespan_reporting::term::termcolor::NoColor;
        let mut buf: Vec<u8> = Vec::new();
        self.0.report_to(&mut NoColor::new(&mut buf));
        write!(f, "graph: {}", String::from_utf8_lossy(&buf).trim_end())
    }
}

/// Renders [`Error::Plan`]'s unresolvable-cycle message.
struct PlanDisplay<'a>(&'a (Graph, PlanErr));

impl fmt::Display for PlanDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (graph, PlanErr::Cycles(c)) = self.0;
        write!(
            f,
            "Planning failed: unable to progress with unresolvable dependency cycles"
        )?;
        write!(f, "Cycles:")?;
        for c in c.iter() {
            write!(
                f,
                "\t{}",
                c.iter()
                    .map(|bsr| graph.get(bsr).unwrap().name.clone())
                    .collect::<Vec<_>>()
                    .join(" -> "),
            )?;
        }
        Ok(())
    }
}

/// Renders [`Error::Execution`]'s conditional exit-code message.
struct ExecutionDisplay<'a> {
    idx: &'a usize,
    code: &'a i32,
    reason: &'a String,
    stderr: &'a String,
    stdout: &'a String,
}

impl fmt::Display for ExecutionDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self.code == 125 {
            write!(f, "invocation {} failed: {}", self.idx, self.reason)?;
        } else {
            write!(f, "invocation {} failed: exit code {}", self.idx, self.code)?;
        }
        if !self.stderr.is_empty() {
            write!(f, "\nstderr:\n{}", self.stderr)?;
        }
        if !self.stdout.is_empty() {
            write!(f, "\nstdout:\n{}", self.stdout)?;
        }
        Ok(())
    }
}

impl Error {
    /// Constructs an error wrapping an IO error when trying to create necessary directories.
    pub(crate) fn setup_dirs(e: std::io::Error, erroring_path: PathBuf) -> Self {
        Self::IO("directory setup", erroring_path, e)
    }
}

impl From<checkouts::Error> for Error {
    fn from(value: checkouts::Error) -> Self {
        match value {
            checkouts::Error::IO(e) => Self::IO("vcs", PathBuf::new(), e),
            checkouts::Error::Other(e) => Self::Other(anyhow::anyhow!(e)),
            checkouts::Error::GitCommandFailed {
                command,
                stderr,
                status,
            } => Self::Other(anyhow::anyhow!(
                "unexpected: git command '{command}' failed ({status}): {stderr}"
            )),
            e @ (checkouts::Error::OptionLike { .. } | checkouts::Error::EmptyValue { .. }) => {
                Self::Other(anyhow::anyhow!("{e}"))
            }
            checkouts::Error::InvalidPath => {
                Self::Other(anyhow::anyhow!("vcs: invalid remote path"))
            }
            checkouts::Error::StatefileInvalid(e) => {
                Self::Other(anyhow::anyhow!("vcs: failed parsing state file: {}", e))
            }
            checkouts::Error::OfflineCacheMiss { remote } => Self::Other(anyhow::anyhow!(
                "vcs: offline cache miss for remote {} — --offline is set; pre-populate \
                 the vcs/ cache or remove the flag",
                remote
            )),
        }
    }
}

impl From<graph::Error> for Error {
    fn from(value: graph::Error) -> Self {
        Error::Graph(Box::new(value))
    }
}

impl From<op::Error> for Error {
    fn from(value: op::Error) -> Self {
        match value {
            op::Error::IO(e) => Self::IO("op", PathBuf::new(), e),
            op::Error::Plan(graph, e) => Self::Plan(Box::new((graph, e))),
            other => Self::Other(anyhow::anyhow!("{}", other)),
        }
    }
}

impl From<orchestrator::Error> for Error {
    fn from(value: orchestrator::Error) -> Self {
        match value {
            orchestrator::Error::IO(e) => Self::IO("vcs", PathBuf::new(), e),
            orchestrator::Error::Other(e) => Self::Other(anyhow::anyhow!(e)),
            orchestrator::Error::Cache(e) => Self::Other(anyhow::anyhow!(e)), // TODO: better error
            orchestrator::Error::BuildFailed(build, e) => {
                Self::Other(anyhow::anyhow!("`{build}` failed to build: {e}"))
            } // TODO: better error
            orchestrator::Error::Sandbox(e) => Self::Other(anyhow::anyhow!(e)), // TODO: better error
            orchestrator::Error::Plan(graph, e) => Self::Plan(Box::new((graph, e))),
            e @ orchestrator::Error::DanglingCacheHit(_) => Self::Other(anyhow::anyhow!("{e}")),
        }
    }
}

impl From<check::Error> for Error {
    fn from(value: check::Error) -> Self {
        match value {
            check::Error::IO(s, p, e) => Self::IO(s, p, e),
            check::Error::Other(e) => Self::Other(e),
            check::Error::Graph(e) => Self::Graph(e),
            // Unreachable through this crate: mctx never hands `check` a token
            // it later fires.
            check::Error::Cancelled => Self::Other(anyhow::anyhow!("checks were cancelled")),
        }
    }
}

impl From<sandbox::Error> for Error {
    fn from(value: sandbox::Error) -> Self {
        match value {
            sandbox::Error::IO(s, p, e) => Self::IO(s, p, e),
            sandbox::Error::Run(doing, e) => Self::Other(anyhow::anyhow!("{doing}: {e}")),
            sandbox::Error::HardlinkFailed(e) => e.into(),
            sandbox::Error::Execution(e) => match e {
                sandbox::error::ExecutionError::InvocationFailed {
                    idx,
                    code,
                    reason,
                    stderr,
                    stdout,
                } => Self::Execution {
                    idx,
                    code,
                    reason,
                    stderr,
                    stdout,
                },
                #[cfg(target_os = "linux")]
                sandbox::error::ExecutionError::SpawnFailed(e) => {
                    Self::Other(anyhow::anyhow!("spawn failed: {}", e))
                }
                sandbox::error::ExecutionError::Cancelled => {
                    Self::Other(anyhow::anyhow!("execution cancelled"))
                }
                sandbox::error::ExecutionError::MountError { .. } => {
                    Self::Other(anyhow::anyhow!(e.to_string()))
                }
                sandbox::error::ExecutionError::NetworkIsolationUnavailable => {
                    Self::Other(anyhow::anyhow!(e.to_string()))
                }
                sandbox::error::ExecutionError::SpawnRefused(_) => {
                    Self::Other(anyhow::anyhow!(e.to_string()))
                }
                #[cfg(target_os = "linux")]
                sandbox::error::ExecutionError::LaunchRefused(_)
                | sandbox::error::ExecutionError::NoInit(_) => {
                    // The error itself, not its text: it prints the same and a caller can
                    // still find it by type.
                    Self::Other(anyhow::Error::new(e))
                }
            },
            sandbox::Error::Output(e) => Self::Other(e.into()),
            sandbox::Error::MappedFile(p) => Self::Other(anyhow::anyhow!(
                "internal: file {} mapped to rootfs",
                p.display()
            )),
            sandbox::Error::Network(e) => Self::Other(anyhow::anyhow!(e.to_string())),
        }
    }
}

impl From<common::HardlinkError> for Error {
    fn from(value: common::HardlinkError) -> Self {
        match value {
            common::HardlinkError::IO(s, p, e) => Self::IO(s, p, e),
            common::HardlinkError::HardlinkFailed(from, _to, e) => {
                Self::IO("hardlinking failed", from, e)
            }
        }
    }
}

impl From<rcache::Error<common::fetchers::AnyRespError>> for Error {
    fn from(value: rcache::Error<common::fetchers::AnyRespError>) -> Self {
        Self::Other(rcache_cause(value))
    }
}

/// Renders an `rcache::Error` as a user-facing cause.
fn rcache_cause(value: rcache::Error<common::fetchers::AnyRespError>) -> anyhow::Error {
    // The arms are not interchangeable: `rcache::Error`'s `Display` Debug-formats itself, so the
    // fallback arm renders a `Config` as `Config("... \"banana\" ...")`, variant name and escaped
    // quotes included. Formatting the inner `msg` gives the clean message.
    match value {
        rcache::Error::Config(msg) => anyhow::anyhow!("{msg}"),
        other => anyhow::anyhow!("{other}"),
    }
}

/// The error for a failed remote artifact cache setup: the rcache cause under
/// a fixed context line, with `hint` in parentheses when the caller's user
/// has a switch to name. Render it with `{:#}` to keep the cause.
pub fn remote_cache_setup_error(
    e: rcache::Error<common::fetchers::AnyRespError>,
    hint: Option<&str>,
) -> anyhow::Error {
    let cause = rcache_cause(e);
    match hint {
        Some(hint) => cause.context(format!(
            "failed to set up the remote artifact cache ({hint})"
        )),
        None => cause.context("failed to set up the remote artifact cache"),
    }
}

impl From<mfile::Error> for Error {
    fn from(e: mfile::Error) -> Self {
        Error::MFile(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A box the launcher refuses reaches the caller as the refusal itself,
    /// which prints once however the chain is printed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_launch_refusal_is_found_by_type() {
        use sandbox::error::ExecutionError;

        let refused = ExecutionError::LaunchRefused(sandbox::Refusal::NetworkProvider);
        let said = refused.to_string();
        let error = Error::from(sandbox::Error::Execution(refused));
        assert_eq!(error.to_string(), said);
        let Error::Other(inner) = error else {
            panic!("another variant: {error:?}");
        };
        assert_eq!(format!("{inner:#}"), said);
        assert!(matches!(
            inner.downcast_ref::<ExecutionError>(),
            Some(ExecutionError::LaunchRefused(
                sandbox::Refusal::NetworkProvider
            ))
        ));
    }

    #[test]
    fn mfile_not_found_display_is_not_doubled() {
        assert_eq!(
            Error::MFile(mfile::Error::NotFound).to_string(),
            "minimal.toml: not found",
        );
    }

    #[test]
    fn mfile_format_error_prints_toml_error_once() {
        let error = mfile::entry::read_entries(b"[boxes.dev\ntype = \"session\"\n")
            .expect_err("the file does not parse");
        assert!(matches!(error, mfile::Error::Format(_)), "{error:?}");
        // `Error` is not `Send`, so anyhow cannot hold it. Walk the chain the
        // way anyhow's `{:#}` does.
        let error = Error::MFile(error);
        let mut printed = error.to_string();
        let mut cause = std::error::Error::source(&error);
        while let Some(e) = cause {
            printed.push_str(&format!(": {e}"));
            cause = e.source();
        }
        assert!(
            printed.starts_with("minimal.toml: invalid TOML: TOML parse error"),
            "{printed}"
        );
        assert_eq!(printed.matches("invalid TOML").count(), 1, "{printed}");
        assert_eq!(printed.matches("TOML parse error").count(), 1, "{printed}");
        assert_eq!(printed.matches("[boxes.dev").count(), 1, "{printed}");
    }

    #[test]
    fn mfile_io_error_prints_io_error_once() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let error = Error::MFile(mfile::Error::IO("minimal file", "p".into(), io));
        let mut printed = error.to_string();
        let mut cause = std::error::Error::source(&error);
        while let Some(e) = cause {
            printed.push_str(&format!(": {e}"));
            cause = e.source();
        }
        assert_eq!(printed.matches("denied").count(), 1, "{printed}");
    }

    #[test]
    fn remote_cache_setup_error_keeps_clean_cause() {
        let err = remote_cache_setup_error(rcache::Error::Config("bad url".into()), None);
        assert_eq!(
            format!("{err:#}"),
            "failed to set up the remote artifact cache: bad url",
        );
    }

    #[test]
    fn remote_cache_setup_error_carries_hint() {
        let err = remote_cache_setup_error(
            rcache::Error::Config("bad url".into()),
            Some("pass --no-fetch to build without it"),
        );
        assert_eq!(
            format!("{err:#}"),
            "failed to set up the remote artifact cache \
             (pass --no-fetch to build without it): bad url",
        );
    }
}
