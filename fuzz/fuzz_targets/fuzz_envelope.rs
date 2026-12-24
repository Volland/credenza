//! The TSP envelope parser never panics, never allocates without bound and stays within the
//! envelope bound on untrusted bytes (m2-tsp-identity task 3.13, tsp-messaging "Envelopes are
//! bounded"): `probe` either refuses at the envelope stage or names a sender and the suites,
//! and the suite check that follows it refuses or passes without decrypting.
#![no_main]

use cz_tsp::envelope::{Limits, check_suites, probe};
use libfuzzer_sys::fuzz_target;

// @tg: verifies:: [[openspec:tsp-messaging#Envelopes are bounded#Fuzzed envelopes]]
fuzz_target!(|data: &[u8]| {
    let limits = Limits::with_inline(64 << 10);
    match probe(data, &limits, 0) {
        Ok(p) => {
            assert!(p.size <= limits.max_envelope());
            assert!(p.ciphertext_len <= data.len());
            let _ = check_suites(&p, None, 0);
        }
        Err(r) => assert_eq!(r.stage, cz_model::Stage::Envelope),
    }
});
