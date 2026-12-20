//! Composite signature decoding never panics, whatever the text, and a signature it accepts
//! re-encodes to the same text: one encoding per value (m0-hybrid-crypto task 5.12).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(sig) = cz_crypto::composite::decode_composite_signature(s) {
            assert_eq!(sig.encode(), s, "accepted a non-canonical signature encoding");
        }
    }
});
