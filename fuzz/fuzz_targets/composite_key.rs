//! Composite key decoding never panics, and a key it accepts re-encodes to the same text: the
//! decoder is strict, so each key has exactly one encoding (m0-hybrid-crypto task 5.12).
#![no_main]

use cz_crypto::composite::{CODES, decode_composite_key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(key) = decode_composite_key(s, &CODES) {
            assert_eq!(
                key.encode(&CODES),
                s,
                "accepted a non-canonical key encoding"
            );
        }
    }
});
