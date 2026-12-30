#![no_main]

//! Fuzzes `File::from_toml_bytes`. Malformed config must return an error, never panic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = mfile::File::from_toml_bytes(data);
});
