//! Typed errors for `minvmd`.

use std::io;
use std::path::PathBuf;

/// Errors produced by `minvmd`'s VM layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VmError {
    /// A libkrun call failed. `op` names the call and `source` carries libkrun's own error.
    #[error("libkrun {op} failed: {source}")]
    Backend { op: &'static str, source: io::Error },

    /// `MINVMD_KRUN_LOG` is not a libkrun log level (`off`, `error`, `warn`, `info`, `debug`,
    /// `trace` or `0` to `5`).
    #[error(
        "MINVMD_KRUN_LOG value {value:?} is not a valid log level \
         (expected off/error/warn/info/debug/trace or 0-5)"
    )]
    InvalidLogLevel { value: String },

    /// No data directory holds every guest image whose override is unset. `var` is the override
    /// of the image being resolved, `unset` every unset override, `searched` each directory
    /// looked in, in order, with the files it lacked.
    #[error("{}", missing_image_text(unset, searched))]
    MissingImage {
        var: &'static str,
        unset: Vec<&'static str>,
        searched: Vec<SearchedDir>,
    },

    /// An I/O error outside libkrun.
    #[error("I/O error: {source}")]
    Io { source: io::Error },

    /// A VM configuration is not valid for the active deployment model.
    #[error("invalid VM configuration ({what}): {reason}")]
    Configuration {
        what: &'static str,
        reason: &'static str,
    },

    /// A `vm_egress` `allow_subnets` entry is not a valid CIDR prefix. `cidr` is the entry.
    #[error(
        "invalid VM configuration (vm_egress): allow_subnets entry \
         {cidr:?} is not a valid CIDR prefix"
    )]
    InvalidEgressSubnet { cidr: String },
}

/// A directory the guest image lookup searched and the image files missing from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchedDir {
    pub dir: PathBuf,
    pub missing: Vec<&'static str>,
}

/// The text of [`VmError::MissingImage`].
fn missing_image_text(unset: &[&'static str], searched: &[SearchedDir]) -> String {
    let looked = if searched.is_empty() {
        "There was no directory to look in: neither XDG_DATA_HOME nor HOME is set, \
         and XDG_DATA_DIRS has no absolute entry."
            .to_owned()
    } else {
        let dirs = searched
            .iter()
            .map(|s| format!("{} (no {})", s.dir.display(), s.missing.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        format!("Looked in {dirs}.")
    };
    let files = if unset.len() == 1 {
        "the image file"
    } else {
        "the image files"
    };
    let vars = unset.join(", ");
    format!(
        "no data directory holds the guest images this boot needs. {looked} \
         Reinstall minimal, or set {vars} to {files}."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_keeps_the_libkrun_error_as_its_source() {
        let err = VmError::Backend {
            op: "VmmBuilder::build",
            source: io::Error::other("no hypervisor"),
        };
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn display_includes_op_and_cause() {
        let err = VmError::Backend {
            op: "VmmBuilder::build",
            source: io::Error::other("no hypervisor"),
        };
        let s = format!("{err}");
        assert!(s.contains("VmmBuilder::build"), "display: {s}");
        assert!(s.contains("no hypervisor"), "display: {s}");
    }
}
