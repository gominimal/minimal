#![no_main]

//! Fuzz `Graph::from_bytes`, which decodes the build graph received over the remote-execution
//! channel. It must return `Err(WireError)` for any malformed input and never panic,
//! over-allocate, or slice out of bounds.
//!
//! Run with an RSS cap so an unbounded allocation surfaces as a crash rather than an OOM:
//!   cargo +nightly fuzz run graph_from_bytes -- -rss_limit_mb=2048

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = graph::Graph::from_bytes(data);
});
