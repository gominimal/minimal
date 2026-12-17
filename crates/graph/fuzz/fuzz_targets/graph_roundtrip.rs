#![no_main]

//! Round-trip check for the graph wire format: for a valid `Graph` of fuzzer-chosen shape,
//! `from_bytes(to_bytes(g))` must preserve every spec (name and spec-hash) and the top-level count.
//!
//! The graph is built inside the `graph` crate (`fuzz_roundtrip`, behind its `fuzzing` feature)
//! because `BuildSpec` and `insert_build` are not public.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    graph::Graph::fuzz_roundtrip(data);
});
