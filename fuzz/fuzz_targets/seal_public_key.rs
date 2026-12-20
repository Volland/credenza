//! X-Wing seal public key decoding never panics, and an accepted key re-encodes to the same
//! bytes (m0-hybrid-crypto task 5.12).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(pk) = cz_crypto::seal::SealPublicKey::from_bytes(data) {
        assert_eq!(pk.to_bytes(), data, "seal public key does not round-trip");
    }
});
