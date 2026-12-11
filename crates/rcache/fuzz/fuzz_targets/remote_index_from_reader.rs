#![no_main]

//! Fuzz the remote-cache index decoder.
//!
//! `IndexFile::from_reader` parses the cache index fetched over the network. It must return an
//! `io::Error` for any malformed input and never panic, over-allocate, or slice out of bounds.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cursor = std::io::Cursor::new(data);
    let _ = rcache::IndexFile::from_reader(&mut cursor);
});
