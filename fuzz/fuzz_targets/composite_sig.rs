//! Composite signature decoding never panics, whatever the text (m0-hybrid-crypto task 5.12).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = cz_crypto::composite::decode_composite_signature(s, &cz_crypto::composite::CODES);
    }
});
