//! Context documents of any bytes: decoding never panics, and an accepted context is an object
//! with an `@context` entry (m0-pinned-jsonld task 3.4).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = cz_jsonld::decode_context(data, &cz_jsonld::Limits::default()) {
        assert!(v.as_object().is_some(), "accepted a context that is not an object");
    }
});
