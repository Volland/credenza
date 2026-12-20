//! Frozen composite vectors (m0-hybrid-crypto task 5.10): `vectors/composite/v1.json` holds
//! composite keys and RFC 10073 signatures over JCS payloads. The check verifies each vector and
//! refuses any whose key frames use a multicodec private-use code.
//!
//! Regenerate (only when the encoding version changes): `CZ_FREEZE=1 cargo test -p cz-crypto
//! --test vector_check vector_freeze -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::{frame, key, multibase, rng};
use cz_crypto::composite::{
    CODES, PRIVATE_USE, decode_composite_key, decode_composite_signature, key_frame_codes, verify,
};
use serde_json::{Value, json};
use wasm_bindgen_test::wasm_bindgen_test;

const FROZEN: &str = include_str!("vectors/composite/v1.json");

/// The vector check: the key's frame codes are not private-use, the key decodes with the pinned
/// codes and comes from the seeds, and the signature verifies over the payload.
fn check_vector(v: &Value) -> Result<(), String> {
    let name = v["name"].as_str().unwrap_or("?");
    let pk = v["publicKey"]
        .as_str()
        .ok_or(format!("{name}: no publicKey"))?;
    let codes = key_frame_codes(pk).map_err(|e| format!("{name}: {e}"))?;
    if let Some(c) = codes.iter().find(|c| PRIVATE_USE.contains(c)) {
        return Err(format!("{name}: private-use code {c:#x}"));
    }
    let key = decode_composite_key(pk, &CODES).map_err(|e| format!("{name}: {e}"))?;
    let seeds = |k: &str| -> [u8; 32] { common::unhex(v[k].as_str().unwrap()).try_into().unwrap() };
    let sk = cz_crypto::composite::CompositeSigningKey::from_seeds(
        &seeds("ed25519Seed"),
        &seeds("mlDsa65Seed"),
    );
    if sk.public_key() != key {
        return Err(format!("{name}: key does not match its seeds"));
    }
    let payload = serde_json::to_vec(&v["payload"]).unwrap();
    let sig = v["signature"]
        .as_str()
        .ok_or(format!("{name}: no signature"))?;
    decode_composite_signature(sig).map_err(|e| format!("{name}: {e}"))?;
    verify(&key, &payload, sig).map_err(|e| format!("{name}: {e}"))
}

fn payloads() -> Vec<Value> {
    vec![
        json!({"type":"Grant","scope":{"path":["notes"],"actions":["read","write"]},"mayDelegate":1}),
        json!({"type":"Message","body":"zażółć gęślą jaźń","n":[0,-0.5,1e21,9_007_199_254_740_991_i64]}),
        json!({}),
    ]
}

#[test]
#[ignore = "writes vectors/composite/v1.json; run with CZ_FREEZE=1"]
fn vector_freeze() {
    if std::env::var("CZ_FREEZE").as_deref() != Ok("1") {
        return;
    }
    let vectors: Vec<Value> = payloads()
        .into_iter()
        .enumerate()
        .map(|(i, payload)| {
            let seed = u8::try_from(i).unwrap() + 1;
            let sk = key(seed);
            let bytes = serde_json::to_vec(&payload).unwrap();
            json!({
                "name": format!("v1-{}", i + 1),
                "ed25519Seed": hex(&[seed; 32]),
                "mlDsa65Seed": hex(&[seed.wrapping_add(100); 32]),
                "publicKey": sk.public_key().encode(&CODES),
                "payload": payload,
                "signature": sk.sign(&bytes, &mut rng(seed)).unwrap(),
            })
        })
        .collect();
    let doc = json!({
        "encoding": "RFC 10073 id-MLDSA65-Ed25519-SHA512, M = JCS(payload), ctx = \"credenza/v1\"; keys multibase z of frame(mldsa-65-pub 0x1211) || frame(ed25519-pub 0xed); signatures multibase u of mldsaSig || ed25519Sig",
        "multicodecTable": "7765808ce7d3c6a3d1eb11e549a579a506dafe0a",
        "vectors": vectors,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/composite/v1.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// @tg: verifies:: [[openspec:hybrid-signatures#Frozen vectors use pinned codes]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn vector_check_frozen_set_passes() {
    let doc: Value = serde_json::from_str(FROZEN).unwrap();
    let vs = doc["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 3);
    for v in vs {
        check_vector(v).unwrap();
    }
    assert!(CODES.private_use().is_empty());
}

// @tg: verifies:: [[openspec:hybrid-signatures#Frozen vectors use pinned codes#Private-use code in a frozen vector]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn vector_check_private_use_code() {
    let doc: Value = serde_json::from_str(FROZEN).unwrap();
    let mut v = doc["vectors"][0].clone();
    v["name"] = json!("seeded-private-use");
    // The same key, its ML-DSA-65 frame re-coded with a private-use code.
    let pk = key(1).public_key();
    let mut raw = frame(0x30_1211, pk.ml_dsa_65().encode().as_slice());
    raw.extend(frame(CODES.ed25519_pub, pk.ed25519().as_bytes()));
    v["publicKey"] = json!(multibase(&raw));
    assert_eq!(
        check_vector(&v),
        Err("seeded-private-use: private-use code 0x301211".to_owned())
    );
}
