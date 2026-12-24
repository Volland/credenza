//! The TSP payload and chunk decoders never panic on untrusted bytes, and what they accept
//! re-encodes to the same bytes (m2-tsp-identity task 3.4: the payload is its JCS form).
#![no_main]

use cz_model::wire::{decode_chunk, decode_payload, encode_chunk, encode_payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = decode_payload(data) {
        let again = encode_payload(&p.message, &p.author_sig, p.data.as_deref()).expect("encode");
        assert_eq!(again, data);
    }
    if let Ok(c) = decode_chunk(data) {
        assert_eq!(encode_chunk(&c).expect("encode"), data);
    }
});
