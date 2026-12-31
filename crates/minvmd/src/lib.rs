//! The host daemon that boots a Linux microVM via libkrun and bridges a host UDS to a vsock port.
//!
//! The `krun` module drives libkrun and compiles only under the `minvmd_libkrun` cfg. The build
//! script sets it when the `libkrun` feature is on and the target is Linux on x86_64 or aarch64, or
//! macOS on aarch64. Without it the crate builds a stub that bails at runtime.

pub mod bep_attach;
pub mod box_registry;
pub mod build_grants;
pub mod cmd;
pub mod config;
#[cfg(any(minvmd_libkrun, test))]
mod console;
pub mod control;
pub mod diag;
pub mod error;
pub mod guest_telemetry;
pub mod image;
pub(crate) mod loggable;
pub mod metrics;
pub mod net;
pub(crate) mod rpc_client;
pub mod sock;
pub mod telemetry;
pub mod timekeep;
pub mod vm;
pub mod volume;

#[cfg(minvmd_libkrun)]
pub mod krun;

pub use error::VmError;
pub use vmhost::{lifecycle, state};

/// Set on the re-exec'd child by `run --detach`. When present, tracing goes to the rotated
/// `<state_dir>/logs/minvmd.log` instead of stdout, which a detached supervisor does not have.
pub const DETACHED_ENV: &str = "MINVMD_DETACHED";

/// Two weeks of daily files.
pub const LOG_KEEP_FILES: usize = 14;

/// A daily-rotated file appender that keeps `LOG_KEEP_FILES` files. Rotation and pruning run
/// inline with writes, so dropping the appender needs no shutdown step.
pub fn build_log_appender(
    dir: &std::path::Path,
    prefix: &str,
) -> Result<tracing_appender::rolling::RollingFileAppender, tracing_appender::rolling::InitError> {
    tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(prefix)
        .max_log_files(LOG_KEEP_FILES)
        .build(dir)
}

#[cfg(test)]
mod log_appender {
    use std::io::Write as _;

    #[test]
    fn writes_to_a_date_suffixed_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut appender = super::build_log_appender(tmp.path(), "minvmd.log").unwrap();
        writeln!(appender, "a record").unwrap();
        appender.flush().unwrap();

        let files: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 1, "one dated file: {files:?}");
        assert!(
            files[0].starts_with("minvmd.log."),
            "date-suffixed name: {}",
            files[0]
        );
        let body = std::fs::read_to_string(tmp.path().join(&files[0])).unwrap();
        assert!(body.contains("a record"), "got: {body}");
    }
}

#[cfg(test)]
mod integration_naming_convention {
    //! The VM lanes select integration harnesses by binary-name suffix (`_integration`,
    //! `_root_integration`), so a test file without the suffix would silently never run.
    //! Helpers in subdirectories are not top-level `*.rs` files and are excluded.

    #[test]
    fn every_integration_test_binary_ends_in_integration() {
        let tests_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let offenders: Vec<String> = std::fs::read_dir(&tests_dir)
            .expect("minvmd/tests directory must exist")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "rs"))
            .filter_map(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            // `_root_integration.rs` also ends in `_integration.rs`, so both variants pass.
            .filter(|name| !name.ends_with("_integration.rs"))
            .collect();
        assert!(
            offenders.is_empty(),
            "every integration test in crates/minvmd/tests/ must end in `_integration.rs` \
             (root harnesses in `_root_integration.rs`) so the VM lanes auto-discover it; \
             offenders: {offenders:?}"
        );
    }
}

#[cfg(test)]
mod state_dir {
    use crate::state::StateDir;

    #[test]
    fn state_dir_still_holds_one_daemon() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sd = StateDir::new(tmp.path().to_path_buf()).unwrap();
        assert_eq!(StateDir::default_path(), crate::state::host_dir());

        let held = sd.try_acquire_alive_lock().unwrap().expect("first daemon");
        assert!(sd.daemon_alive().unwrap());

        let second = StateDir::open_existing(tmp.path().to_path_buf());
        assert!(
            second.try_acquire_alive_lock().unwrap().is_none(),
            "a second daemon must not take the alive lock while the first holds it"
        );
        drop(held);
    }
}
