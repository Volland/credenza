//! Helpers shared by the cz-identity integration tests: deterministic keys and log fixtures.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code
#![allow(dead_code)] // each test file uses part of it

use chacha20::ChaCha20Rng;
use cz_crypto::composite::CompositeSigningKey;
use cz_identity::{
    IdentityError, LogMethod, LogWriter, Signer, Timestamp, VerifiedLog, VerifyOptions, WebvhLog,
    composite_multikey, ed25519_multikey, key_hash,
};
use rand_core::SeedableRng;
use serde_json::{Map, Value, json};

pub fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

pub fn t(s: &str) -> Timestamp {
    Timestamp::from_rfc3339(s).unwrap()
}

/// The verifier's clock in fixtures.
pub fn now() -> Timestamp {
    t("2028-01-01T00:00:00Z")
}

pub fn ed(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

pub fn composite(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
}

pub fn ed_mk(seed: u8) -> String {
    ed25519_multikey(&ed(seed).verifying_key())
}

pub fn composite_mk(seed: u8) -> String {
    composite_multikey(&composite(seed).public_key())
}

pub fn ed_hash(seed: u8) -> String {
    key_hash(&ed_mk(seed))
}

pub fn composite_hash(seed: u8) -> String {
    key_hash(&composite_mk(seed))
}

pub fn params(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => panic!("parameters must be an object"),
    }
}

/// A DID document for `did` (which may hold `{SCID}`) whose `#key-1` is `multikey`.
pub fn doc(did: &str, multikey: &str) -> Value {
    let key = format!("{did}#key-1");
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [{
            "id": key, "type": "Multikey", "controller": did, "publicKeyMultibase": multikey,
        }],
        "authentication": [key],
        "assertionMethod": [key],
    })
}

/// A standard log's first entry on `example.com`, signed by Ed25519 key `signer`.
pub fn standard(signer: u8, p: Value, time: &str) -> LogWriter {
    let key = ed(signer);
    LogWriter::create(
        LogMethod::Standard,
        t(time),
        params(p),
        doc("did:webvh:{SCID}:example.com", &ed_mk(signer)),
        &Signer::Ed25519(&key),
        &mut rng(signer),
        |_| {},
    )
    .unwrap()
}

/// Append an entry signed by Ed25519 key `signer`, keeping the last document unless one is given.
pub fn append_ed(w: &mut LogWriter, signer: u8, p: Value, time: &str) {
    let state = w.last_state().unwrap().clone();
    let key = ed(signer);
    w.append(
        t(time),
        params(p),
        state,
        &Signer::Ed25519(&key),
        &mut rng(signer),
        |_| {},
    )
    .unwrap();
}

/// Append an entry signed by composite key `signer`.
pub fn append_composite(w: &mut LogWriter, signer: u8, p: Value, time: &str) {
    let state = w.last_state().unwrap().clone();
    let key = composite(signer);
    w.append(
        t(time),
        params(p),
        state,
        &Signer::Composite(&key),
        &mut rng(signer),
        |_| {},
    )
    .unwrap();
}

pub fn verify(log: &[u8]) -> Result<VerifiedLog, IdentityError> {
    WebvhLog::verify(log, &VerifyOptions::at(now()))
}

/// The log's lines as JSON values.
pub fn entries(log: &[u8]) -> Vec<Value> {
    log.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect()
}

/// A log from JSON values, one line each.
pub fn jsonl(entries: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.extend_from_slice(&serde_json::to_vec(e).unwrap());
        out.push(b'\n');
    }
    out
}

pub fn invalid(entry: usize, reason: &'static str) -> Result<VerifiedLog, IdentityError> {
    Err(IdentityError::LogInvalid { entry, reason })
}
