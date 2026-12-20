//! Known-answer tests (m0-hybrid-crypto task 5.9): NIST ACVP ML-DSA-65 (keyGen, deterministic
//! external/pure sigGen, sigVer) and ML-KEM-768 (keyGen, encapsulation, decapsulation), the X-Wing
//! vectors of draft-connolly-cfrg-xwing-kem-06 (also through `cz_crypto::seal` key derivation),
//! and RFC 8032 section 7.1. Natively and under wasm32 (`wasm-pack test --node crates/cz-crypto`).
//! Sources and extraction: `vectors/SOURCES.md`, `vectors/extract.py`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code
#![allow(deprecated)] // ACVP gives expanded ML-DSA keys; `from_expanded`/`to_expanded` read them

mod common;

use common::{Replay, unhex};
use ml_dsa::{ExpandedSigningKey, KeyExport as _, Keypair as _, MlDsa65};
use ml_kem::{ExpandedKeyEncoding as _, MlKem768};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use wasm_bindgen_test::wasm_bindgen_test;
use x_wing::{Decapsulate as _, Decapsulator as _, Encapsulate as _};

fn cases(json: &str) -> Vec<Value> {
    serde_json::from_str::<Vec<Value>>(json).unwrap()
}

fn h(v: &Value, k: &str) -> Vec<u8> {
    unhex(v[k].as_str().unwrap())
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors#Vectors on wasm32]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_ml_dsa_65_keygen() {
    let v = cases(include_str!("vectors/acvp/mldsa65-keygen.json"));
    for t in &v {
        let seed: [u8; 32] = h(t, "seed").try_into().unwrap();
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed.into());
        assert_eq!(
            sk.verifying_key().encode().as_slice(),
            h(t, "pk"),
            "tc {}",
            t["tcId"]
        );
        assert_eq!(
            sha256_hex(sk.expanded_key().to_expanded().as_slice()),
            t["skSha256"].as_str().unwrap()
        );
    }
    assert_eq!(v.len(), 25);
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_ml_dsa_65_siggen_deterministic() {
    let v = cases(include_str!("vectors/acvp/mldsa65-siggen.json"));
    for t in &v {
        let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(
            &h(t, "sk").as_slice().try_into().unwrap(),
        );
        let sig = sk
            .sign_deterministic(&h(t, "message"), &h(t, "context"))
            .unwrap();
        assert_eq!(
            sig.encode().as_slice(),
            h(t, "signature"),
            "tc {}",
            t["tcId"]
        );
    }
    assert_eq!(v.len(), 15);
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_ml_dsa_65_sigver() {
    let v = cases(include_str!("vectors/acvp/mldsa65-sigver.json"));
    for t in &v {
        let pk =
            ml_dsa::VerifyingKey::<MlDsa65>::decode(&h(t, "pk").as_slice().try_into().unwrap());
        let ok = h(t, "signature")
            .as_slice()
            .try_into()
            .ok()
            .and_then(|e| ml_dsa::Signature::<MlDsa65>::decode(&e))
            .is_some_and(|s| pk.verify_with_context(&h(t, "message"), &h(t, "context"), &s));
        assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "tc {}", t["tcId"]);
    }
    assert_eq!(v.len(), 15);
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_ml_kem_768_keygen() {
    let v = cases(include_str!("vectors/acvp/mlkem768-keygen.json"));
    for t in &v {
        let seed: [u8; 64] = [h(t, "d"), h(t, "z")].concat().try_into().unwrap();
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed.into());
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            h(t, "ek"),
            "tc {}",
            t["tcId"]
        );
        assert_eq!(
            sha256_hex(dk.to_expanded_bytes().as_slice()),
            t["dkSha256"].as_str().unwrap()
        );
    }
    assert_eq!(v.len(), 25);
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_ml_kem_768_encapsulation() {
    let v = cases(include_str!("vectors/acvp/mlkem768-encap.json"));
    for t in &v {
        let ek =
            ml_kem::EncapsulationKey::<MlKem768>::new(&h(t, "ek").as_slice().try_into().unwrap())
                .unwrap();
        let m: [u8; 32] = h(t, "m").try_into().unwrap();
        let (c, k) = ek.encapsulate_deterministic(&m.into());
        assert_eq!(c.as_slice(), h(t, "c"), "tc {}", t["tcId"]);
        assert_eq!(k.as_slice(), h(t, "k"), "tc {}", t["tcId"]);
    }
    assert_eq!(v.len(), 25);
}

/// Valid and modified ciphertexts: the expected key is the decapsulation result in both cases
/// (the implicit-rejection key for a modified ciphertext).
// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_ml_kem_768_decapsulation() {
    let v = cases(include_str!("vectors/acvp/mlkem768-decap.json"));
    for t in &v {
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_expanded_bytes(
            &h(t, "dk").as_slice().try_into().unwrap(),
        )
        .unwrap();
        let k = dk.decapsulate(&h(t, "c").as_slice().try_into().unwrap());
        assert_eq!(
            k.as_slice(),
            h(t, "k"),
            "tc {} ({})",
            t["tcId"],
            t["testPassed"]
        );
    }
    assert_eq!(v.len(), 10);
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_xwing_draft_06() {
    let v = cases(include_str!("vectors/xwing/draft-06.json"));
    for (i, t) in v.iter().enumerate() {
        let seed: [u8; 32] = h(t, "seed").try_into().unwrap();
        assert_eq!(seed.to_vec(), h(t, "sk"), "draft-06: sk is the seed");
        let dk = x_wing::DecapsulationKey::from(seed);
        let ek = dk.encapsulation_key();
        assert_eq!(ek.to_bytes().as_slice(), h(t, "pk"), "vector {i}");
        let (ct, ss) = ek.encapsulate_with_rng(&mut Replay(h(t, "eseed")));
        assert_eq!(ct.as_slice(), h(t, "ct"), "vector {i}");
        assert_eq!(ss.as_slice(), h(t, "ss"), "vector {i}");
        assert_eq!(dk.decapsulate(&ct).as_slice(), h(t, "ss"), "vector {i}");
        // The seal derives the same X-Wing key from the same seed.
        let seal_pk = cz_crypto::seal::SealPrivateKey::from_seed(&seed).public_key();
        assert_eq!(seal_pk.to_bytes(), h(t, "pk"), "vector {i}: seal key");
    }
    assert_eq!(v.len(), 3);
}

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_rfc8032_ed25519() {
    use ed25519_dalek::Signer as _;
    let v = cases(include_str!("vectors/rfc8032/ed25519.json"));
    for t in &v {
        let sk = ed25519_dalek::SigningKey::from_bytes(&h(t, "secretKey").try_into().unwrap());
        assert_eq!(
            sk.verifying_key().as_bytes().as_slice(),
            h(t, "publicKey"),
            "TEST {}",
            t["name"]
        );
        let sig = sk.sign(&h(t, "message"));
        assert_eq!(
            sig.to_bytes().as_slice(),
            h(t, "signature"),
            "TEST {}",
            t["name"]
        );
        sk.verifying_key()
            .verify_strict(&h(t, "message"), &sig)
            .unwrap();
    }
    assert_eq!(v.len(), 5);
}

fn b64(v: &Value, k: &str) -> Vec<u8> {
    use base64ct::{Base64, Encoding as _};
    Base64::decode_vec(v[k].as_str().unwrap()).unwrap()
}

/// RFC 10073 Appendix E, `id-MLDSA65-Ed25519-SHA512`: the key from `sk` is `pk`, both published
/// signatures (empty and non-empty context) verify, and a fresh signature verifies under `pk`.
// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn kat_rfc10073_mldsa65_ed25519() {
    use cz_crypto::accept::{CompositeCheck, accept_composite};
    use cz_crypto::composite::{
        CompositePublicKey, CompositeSignature, CompositeSigningKey, Primitives, check_rfc10073,
    };
    let t: Value =
        serde_json::from_str(include_str!("vectors/rfc10073/mldsa65-ed25519-sha512.json")).unwrap();
    let (m, ctx) = (b64(&t, "m"), b64(&t, "ctx"));
    let sk = CompositeSigningKey::from_rfc10073(&b64(&t, "sk").try_into().unwrap());
    let pk = CompositePublicKey::from_rfc10073(&b64(&t, "pk")).unwrap();
    assert_eq!(sk.public_key(), pk);
    assert_eq!(pk.to_rfc10073(), b64(&t, "pk"));
    let both = CompositeCheck {
        ed25519: true,
        ml_dsa_65: true,
    };
    for (sig, c) in [("s", &b""[..]), ("sWithContext", &ctx[..])] {
        let s = CompositeSignature::from_bytes(&b64(&t, sig)).unwrap();
        assert_eq!(s.to_bytes(), b64(&t, sig));
        assert_eq!(
            check_rfc10073(&mut Primitives, &pk, &m, c, &s).unwrap(),
            both,
            "{sig}"
        );
        // The context is bound: the other context fails both halves.
        let other: &[u8] = if c.is_empty() { &ctx } else { b"" };
        let r = check_rfc10073(&mut Primitives, &pk, &m, other, &s).unwrap();
        assert!(!r.ed25519 && !r.ml_dsa_65, "{sig} under the other context");
    }
    let fresh = sk.sign_rfc10073(&m, &ctx, &mut common::rng(9)).unwrap();
    assert!(accept_composite(
        check_rfc10073(&mut Primitives, &pk, &m, &ctx, &fresh).unwrap()
    ));
}
