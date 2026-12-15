#![no_main]

//! Fuzzes `SpecHash::from_hex`. Malformed hex must return an error, never panic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = common::SpecHash::from_hex(data);
});
