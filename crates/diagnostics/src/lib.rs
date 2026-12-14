//! App-agnostic machinery for diagnostic support bundles: the tar+zstd [`BundleWriter`], the
//! manifest types, secret redaction, and bounded collectors for directories, subprocess output,
//! logs, the telemetry spool, the kernel ring buffer, disks, the host and the terminal.

pub mod bundle;
pub mod capture;
#[cfg(unix)]
pub mod disk;
#[cfg(unix)]
pub mod kmsg;
pub mod listing;
pub mod logs;
pub mod manifest;
#[cfg(unix)]
pub mod net;
#[cfg(unix)]
pub mod power;
#[cfg(unix)]
pub mod procs;
pub mod redact;
pub mod spool;
#[cfg(unix)]
pub mod system;
#[cfg(unix)]
pub mod terminal;

/// Per-collector deadline, so one wedged collector cannot stall the whole bundle.
pub const COLLECTOR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs one collector future under [`COLLECTOR_TIMEOUT`], recording a failure or timeout in the
/// manifest and continuing. No collector may abort the bundle.
///
/// The macro emits no log event, because a daemon and a CLI report a failure differently.
/// This is a macro so the future's borrow of the writer ends before the error arms re-borrow it.
/// The four-argument form takes `FnOnce(&str /* collector */, &str /* error */)`, called before
/// the manifest is written.
#[macro_export]
macro_rules! collect_step {
    ($w:expr, $name:expr, $fut:expr) => {
        $crate::collect_step!($w, $name, $fut, |_: &str, _: &str| {})
    };
    ($w:expr, $name:expr, $fut:expr, $on_error:expr) => {{
        let name: String = $name.into();
        let started = std::time::Instant::now();
        let failure = match tokio::time::timeout($crate::COLLECTOR_TIMEOUT, $fut).await {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("{e:#}")),
            Err(_) => Some(format!("timed out after {:?}", $crate::COLLECTOR_TIMEOUT)),
        };
        if let Some(error) = failure {
            ($on_error)(name.as_str(), error.as_str());
            $w.error(name, error, started.elapsed());
        }
    }};
}

pub use bundle::{
    BundleSink, BundleWriter, LOG_TAIL_CAP, MAX_LOG_TAIL_BYTES, open_regular_nofollow,
};
pub use capture::{
    Capture, CaptureError, command_capture, command_capture_capped, command_stdout,
    first_stdout_line,
};
#[cfg(unix)]
pub use disk::{DiskUsage, disk_usage};
pub use listing::{Listing, listing, listing_pruned};
pub use logs::{newest_matching, newest_rotated, try_newest_matching};
pub use manifest::{
    CollectedEntry, CollectorError, Manifest, ProjectIdentity, ProjectScope, Redaction,
    SkippedEntry,
};
#[cfg(unix)]
pub use system::{DiskInfo, SystemInfo, system_info};
#[cfg(unix)]
pub use terminal::{StreamInfo, TerminalInfo, WinSize, terminal_info};
