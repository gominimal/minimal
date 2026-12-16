//! Error types for the checkouts crate.

/// Errors that can occur when managing git repository checkouts.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An I/O error occurred.
    #[error("I/O error: {0}")]
    IO(#[from] std::io::Error),

    /// A git command failed to execute successfully.
    #[error("git command '{command}' failed ({status}): {stderr}")]
    GitCommandFailed {
        /// The git command that failed
        command: String,
        /// The stderr output from the failed command
        stderr: String,
        /// The rendered `std::process::ExitStatus`. A signal kill leaves only what git wrote
        /// before dying, which can be a benign line such as a templates warning.
        status: String,
    },

    /// The repository path is invalid (e.g., contains invalid UTF-8) or for a different remote.
    #[error("invalid path")]
    InvalidPath,

    /// A repository URL or ref that starts with `-`. Git would read it as
    /// an option.
    #[error(
        "The {what} {value:?} starts with \"-\". Git reads it as an option. \
         Change the {what} in minimal.toml or in --upstream."
    )]
    OptionLike {
        /// `"repository URL"` or `"ref"`.
        what: &'static str,
        /// The refused value. A URL has its userinfo, query and fragment removed.
        value: String,
    },

    /// An empty repository URL or ref.
    #[error("The {what} is empty. Set the {what} in minimal.toml or in --upstream.")]
    EmptyValue {
        /// `"repository URL"` or `"ref"`.
        what: &'static str,
    },

    /// A generic error with a custom message.
    #[error("other: {0}")]
    Other(String),

    /// Failed to read the statefile.
    #[error("statefile invalid: {0}")]
    StatefileInvalid(#[source] serde_json_lenient::Error),

    /// Offline mode is set and the checkout would need a clone or a fetch.
    #[error(
        "offline cache miss for git remote {remote} — \
         --offline is set; pre-populate the vcs/ cache or remove the flag"
    )]
    OfflineCacheMiss { remote: String },
}

impl Error {
    /// Creates a new error with a custom message.
    pub fn other<S: Into<String>>(msg: S) -> Self {
        Error::Other(msg.into())
    }
}
