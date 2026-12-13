//! Box Egress Proxy (BEP): the credential modules a box can be granted, and the sealed value that
//! stands in a box for a credential.
//!
//! Only this host's proxy can open a sealed value, and only for the box, host and module it was
//! sealed for. The proxy refuses the value at or after its expiry. It records the value's mode for
//! the audit but does not check the mode against the request. It admits an authority only when it
//! is in both the host set the value was sealed under and the current host set.

pub mod audit;

/// The first line `bep serve` prints when it refuses to start over an unreadable audit log line.
/// `minvmd` matches it in the proxy's log.
pub const UNREADABLE_AUDIT_LOG_REFUSAL: &str =
    "bep did not start, because its audit log has lines that it cannot read.";
pub mod boxes;
pub mod ca;
pub mod control;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod file_items;
pub mod forward;
pub mod handle;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod host_items;
pub mod http;
pub mod inject;
pub mod keys;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod linux_store;
pub mod listener;
pub mod module;
pub mod proxy;
pub mod publish;
pub mod redeem;
pub mod redeemer;
pub mod revoke;
pub mod seal;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod sealed_tpm;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod secret_items;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod secret_service;
pub mod signin;
pub mod store;
pub mod supervisor;
#[cfg(target_os = "linux")]
pub mod tpm;
pub mod upstream;
