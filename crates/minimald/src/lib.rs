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
// The rule a task's attachment entries meet on the daemon (inbox#602).
mod task_attachments;
#[cfg(target_os = "linux")]
pub mod telemetry_forward;
#[cfg(any(test, feature = "test-support"))]
pub mod test_harness;
pub mod traced;
mod trust_store;
mod workspace_delta;

/// Env var that the client must set (via `env_request`) before the SFTP
/// subsystem request, naming which session the SFTP channel attaches to.
const MINIMAL_SESSION_ID_ENV: &str = "MINIMAL_SESSION_ID";

/// Represents the parameters of a requested PTY.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RequestedPty {
    char_sizes: (u32, u32),
    pixel_sizes: (u32, u32),
    term: String,
    modes: Vec<(russh::Pty, u32)>,
}

/// Represents the currently configured parameters for a channel being created.
#[derive(Debug)]
pub struct ChannelConfig {
    pub(crate) env_vars: BTreeMap<String, String>,
    pub(crate) pty: Option<RequestedPty>,
}

/// The fix to run for a host that refuses the unprivileged user namespace
/// every session sandbox needs. One source for the daemon's startup warning
/// and the spawn-failed attach error, so both name the same remediation:
/// the daemon's own remedy for the restriction, the text the create gate's
/// refusal carries too.
#[cfg(target_os = "linux")]
#[must_use]
pub fn userns_restriction_fix(restriction: sandbox::UsernsRestriction) -> String {
    restriction.remedy(sandbox::RemedyTarget::Daemon {
        bin: &server::this_daemon_path(),
    })
}

#[cfg(test)]
mod integration_naming_convention {
    //! Guards the integration-test auto-discovery contract (root variant). The
    //! native lane's `minimald-root-integration` job selects harnesses by
    //! binary-name suffix (`-E 'binary(/_root_integration$/)'`) instead of a
    //! hardcoded `--test` list, so a new
    //! `crates/minimald/tests/*_root_integration.rs` runs with no workflow edit.
    //! A root harness whose name lacks the suffix would silently drop out of that
    //! job; this unit test (runs in `core-tests`) fails loudly instead. See
    //! `minvmd`'s guard for when to add an integration harness vs. a full-system
    //! e2e script.

    /// Files intentionally NOT auto-discovered: `mesh_uc7` is the mothballed
    /// WireGuard mesh proof (feature `networking-wg`, off by default, no CI lane
    /// runs it), so it deliberately keeps a non-convention name.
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
