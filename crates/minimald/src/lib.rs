#![recursion_limit = "256"]

use std::collections::BTreeMap;

mod attach_shell;
mod audit;
mod box_actor;
mod box_manager;
pub mod box_ops;
pub mod box_runtime;
pub mod build_boxes;
pub mod channel_progress;
#[cfg(target_os = "linux")]
pub mod cloexec_vsock;
pub mod connection;
mod diag;
pub mod env;
mod exec;
#[cfg(target_os = "linux")]
pub mod guest;
mod hooks;
mod in_box_task;
mod maintenance;
#[cfg(target_os = "linux")]
pub mod net;
pub mod nsenter;
#[cfg(target_os = "linux")]
pub mod reaper;
pub mod rpc;
mod sandbox_progress;
pub mod server;
mod sftp;
mod store;
mod task_attachments;
#[cfg(target_os = "linux")]
pub mod telemetry_forward;
#[cfg(any(test, feature = "test-support"))]
pub mod test_harness;
pub mod traced;
mod trust_store;
mod workspace_delta;

/// The client sets this via `env_request` before the SFTP subsystem request to name the session.
const MINIMAL_SESSION_ID_ENV: &str = "MINIMAL_SESSION_ID";

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RequestedPty {
    char_sizes: (u32, u32),
    pixel_sizes: (u32, u32),
    term: String,
    modes: Vec<(russh::Pty, u32)>,
}

#[derive(Debug)]
pub struct ChannelConfig {
    pub(crate) env_vars: BTreeMap<String, String>,
    pub(crate) pty: Option<RequestedPty>,
}

/// The fix to run for a host that refuses the unprivileged user namespace every session sandbox
/// needs. The startup warning and the spawn-failed attach error both use it.
#[cfg(target_os = "linux")]
#[must_use]
pub fn userns_restriction_fix(restriction: sandbox::UsernsRestriction) -> String {
    restriction.remedy(sandbox::RemedyTarget::Daemon {
        bin: &server::this_daemon_path(),
    })
}

#[cfg(test)]
mod integration_naming_convention {
    //! The `minimald-root-integration` job selects harnesses by binary-name suffix. A harness
    //! whose name lacks the suffix would silently drop out of that job, so this test fails.

    /// `mesh_uc7` needs the `networking-wg` feature and no CI lane runs it.
    const ALLOWLIST: &[&str] = &["mesh_uc7.rs"];

    #[test]
    fn every_integration_test_binary_ends_in_integration() {
        let tests_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let offenders: Vec<String> = std::fs::read_dir(&tests_dir)
            .expect("minimald/tests directory must exist")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "rs"))
            .filter_map(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            // `_root_integration.rs` also ends in `_integration.rs`, so both variants pass.
            .filter(|name| {
                !name.ends_with("_integration.rs") && !ALLOWLIST.contains(&name.as_str())
            })
            .collect();
        assert!(
            offenders.is_empty(),
            "every integration test in crates/minimald/tests/ must end in `_integration.rs` \
             (root harnesses in `_root_integration.rs`) so the native lane auto-discovers it, \
             or be added to ALLOWLIST if deliberately un-run; offenders: {offenders:?}"
        );
    }
}
