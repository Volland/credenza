//! Bundle envelope header decoding never panics, whatever the bytes, and acceptance of what it
//! decodes never panics either (m0-tiramemsu-contract task 3.4).
#![no_main]

use cz_crypto::bundle::{SignerKey, accept_bundle, decode_bundle_envelope};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(env) = decode_bundle_envelope(data) {
        let _ = accept_bundle(&env, &SignerKey::Composite);
        let _ = accept_bundle(&env, &SignerKey::Classical);
    }
});
