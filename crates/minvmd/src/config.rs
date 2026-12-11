//! Persisted per-VM resource configuration in `config.toml`.
//!
//! Kept apart from [`State`](crate::state::State), which is reset on every stop or crash.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A `None` field means unset, so the built-in default applies. The matching environment variable
/// overrides a set value (see [`crate::cmd::effective_ram_mib`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResourceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_mib: Option<u32>,
    /// Per-box cap on concurrent Box Egress Proxy connections. Read at boot, so a change takes
    /// effect on the next boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bep_per_box_cap: Option<u32>,
}

impl ResourceConfig {
    #[must_use]
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("config.toml")
    }

    /// A missing file yields the all-`None` default.
    pub fn read(dir: &Path) -> io::Result<Self> {
        match std::fs::read_to_string(Self::path(dir)) {
            Ok(s) => toml::from_str(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn write(&self, dir: &Path) -> io::Result<()> {
        crate::state::atomic_write_toml(&Self::path(dir), self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn missing_file_reads_as_default() {
        let tmp = temp_dir();
        let cfg = ResourceConfig::read(tmp.path()).expect("read");
        assert_eq!(cfg, ResourceConfig::default());
        assert!(cfg.vcpus.is_none() && cfg.ram_mib.is_none());
        assert!(cfg.bep_per_box_cap.is_none());
    }

    #[test]
    fn round_trips_through_toml() {
        let tmp = temp_dir();
        let cfg = ResourceConfig {
            vcpus: Some(4),
            ram_mib: Some(6144),
            bep_per_box_cap: Some(128),
        };
        cfg.write(tmp.path()).expect("write");
        let read_back = ResourceConfig::read(tmp.path()).expect("read");
        assert_eq!(read_back, cfg);
    }

    #[test]
    fn partial_config_round_trips() {
        let tmp = temp_dir();
        let cfg = ResourceConfig {
            vcpus: None,
            ram_mib: Some(3072),
            bep_per_box_cap: None,
        };
        cfg.write(tmp.path()).expect("write");
        assert_eq!(ResourceConfig::read(tmp.path()).expect("read"), cfg);
    }

    #[test]
    fn write_is_atomic_and_leaves_no_tmp() {
        let tmp = temp_dir();
        let cfg = ResourceConfig {
            vcpus: Some(2),
            ram_mib: None,
            bep_per_box_cap: None,
        };
        cfg.write(tmp.path()).expect("write");
        let target = ResourceConfig::path(tmp.path());
        assert!(target.exists(), "config.toml must exist");
        assert!(
            !target.with_extension("toml.tmp").exists(),
            "tmp sibling must not survive the atomic rename"
        );
    }
}
