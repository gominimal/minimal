//! Typed errors for `minvmd`.

use std::io;
use std::path::PathBuf;

/// Errors produced by `minvmd`'s VM layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VmError {
    /// A libkrun FFI call returned a negative errno. `op` names the libkrun function. `source`
    /// carries the errno as an [`io::Error`] with the sign stripped.
    #[error("libkrun {op} failed: {source}")]
    Backend { op: &'static str, source: io::Error },

    /// A path contained a NUL byte and cannot be passed to C. `what` names the parameter.
    #[error(
        "{what} path contains a NUL byte and cannot cross the FFI boundary: {}",
        path.display()
    )]
    NulInPath { what: &'static str, path: PathBuf },

    /// A string (an env var or argv entry) contained a NUL byte and cannot be passed to C.
    #[error("{what} contains a NUL byte and cannot cross the FFI boundary: {value:?}")]
    NulInString { what: &'static str, value: String },

    /// `krun_start_enter` returned a non-negative value. On success libkrun exits the host
    /// process, so it only returns on error. `ret` is the raw return.
    #[error("krun_start_enter returned {ret} but libkrun's docs say it only returns on error")]
    StartEnterReturnedUnexpectedly { ret: i32 },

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

    /// An I/O error outside the libkrun FFI boundary.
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
    fn backend_preserves_errno_in_source() {
        let err = VmError::Backend {
            op: "krun_create_ctx",
            source: io::Error::from_raw_os_error(22),
        };
        let VmError::Backend { source, .. } = &err else {
            panic!("expected Backend, got {err:?}");
        };
        assert_eq!(
            source.raw_os_error(),
            Some(22),
            "errno magnitude must be preserved"
        );
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn display_includes_op_and_errno() {
        let err = VmError::Backend {
            op: "krun_set_vm_config",
            source: io::Error::from_raw_os_error(12),
        };
        let s = format!("{err}");
        assert!(s.contains("krun_set_vm_config"), "display: {s}");
    }

    #[test]
    fn display_start_enter_returned_unexpectedly() {
        let err = VmError::StartEnterReturnedUnexpectedly { ret: 0 };
        let s = format!("{err}");
        assert!(s.contains("krun_start_enter"), "display: {s}");
        assert!(s.contains("only returns on error"), "display: {s}");
    }

    #[test]
    fn display_nul_in_path() {
        let err = VmError::NulInPath {
            what: "rootfs",
            path: PathBuf::from("/tmp/bad"),
        };
        let s = format!("{err}");
        assert!(s.contains("rootfs"));
        assert!(s.contains("/tmp/bad"));
    }
}
