#![no_main]

//! Fuzzes `jq::parse_file` on the JSON branch, selected by the `.json` extension. Malformed JSON
//! must return a `JqError`, never panic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = common::jq::parse_file("x.json", data.to_vec());
});
