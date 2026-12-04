#![no_main]

//! Fuzz `diagnostics::redact::mask_argv` — the default-deny mask a bundle
//! applies to an argv whose element boundaries are known (spec 10 R5.6,
//! R5.7).
//!
//! The input is split at NUL bytes into elements, as `/proc/<pid>/cmdline`
//! is. The target asserts what the function promises for every argv, beyond
//! not panicking on any text: the masked argv has as many elements as the
//! argv, and masking it again changes nothing.

use libfuzzer_sys::fuzz_target;

use diagnostics::redact::mask_argv;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let argv: Vec<&str> = text.split('\0').collect();
    let once: Vec<String> = mask_argv(&argv)
        .into_iter()
        .map(std::borrow::Cow::into_owned)
        .collect();
    assert_eq!(once.len(), argv.len(), "the mask changed the element count");
    let twice: Vec<String> = mask_argv(&once)
        .into_iter()
        .map(std::borrow::Cow::into_owned)
        .collect();
    assert_eq!(once, twice, "masking twice differs from masking once");
});
