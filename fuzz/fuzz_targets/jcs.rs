//! JCS canonicalization never panics, and its output is a fixed point: canonical bytes
//! canonicalize to themselves (m0-hybrid-crypto task 5.12).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = cz_crypto::jcs::canonicalize(data) {
        assert_eq!(
            cz_crypto::jcs::canonicalize(&c).as_deref(),
            Ok(c.as_slice()),
            "JCS not idempotent"
        );
    }
});
