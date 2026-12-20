//! JCS against tiramemsu (m0-hybrid-crypto task 5.4, design D4). `vectors/tiramemsu/
//! signed-bundles.jsonl` holds bundles signed by tiramemsu's own `SignedBundle::sign` (commit in
//! SOURCES.md): Ed25519 over tiramemsu's canonical JSON of `{alg, bundle, keyId, signedAt}`.
//! Credenza rebuilds that object, canonicalizes it with `cz_crypto::jcs` and verifies tiramemsu's
//! signature over the result, so a single differing byte fails the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use cz_crypto::jcs::canonicalize_value;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

const CORPUS: &str = include_str!("vectors/tiramemsu/signed-bundles.jsonl");

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

#[test]
fn jcs_tiramemsu_signed_bundles() {
    let mut n = 0;
    for line in CORPUS.lines().filter(|l| !l.trim().is_empty()) {
        let j: serde_json::Value = serde_json::from_str(line).unwrap();
        let env = &j["envelope"];
        let sig = &env["signature"];
        let signed = serde_json::json!({
            "alg": sig["alg"],
            "bundle": env["bundle"],
            "keyId": sig["keyId"],
            "signedAt": sig["signedAt"],
        });
        let bytes = canonicalize_value(&signed).unwrap();
        let key =
            VerifyingKey::from_bytes(&unhex::<32>(j["publicKeyHex"].as_str().unwrap())).unwrap();
        let s = Signature::from_bytes(&unhex::<64>(j["sigHex"].as_str().unwrap()));
        key.verify(&bytes, &s).unwrap_or_else(|e| {
            panic!("bundle {n}: canonical bytes differ from tiramemsu's ({e})")
        });
        n += 1;
    }
    assert_eq!(n, 9);
}
