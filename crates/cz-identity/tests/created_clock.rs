//! The creation clock (identity-resolution "Credential proofs verify against the key valid at
//! creation", m2-tsp-identity design D3): issuer proofs resolve the key valid at their `created`
//! in the issuer's verified history, never later than receipt.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, PublicKey, VerifiedLog, key_at_creation, proof_time};
use ed25519_dalek::Signer as _;
use serde_json::json;

/// An issuer whose document key is Ed25519 key 31 until 2026-01-01, then key 32 (same method
/// id `#key-1`); with `drop`, the rotated version lists the new key as `#key-2` instead.
fn issuer(drop: bool) -> VerifiedLog {
    let mut w = cz_identity::LogWriter::create(
        cz_identity::LogMethod::Standard,
        t("2025-01-01T00:00:00Z"),
        params(json!({"updateKeys": [ed_mk(1)]})),
        doc("did:webvh:{SCID}:example.com", &ed_mk(31)),
        &cz_identity::Signer::Ed25519(&ed(1)),
        &mut rng(1),
        |_| {},
    )
    .unwrap();
    let did = w.last_state().unwrap()["id"].as_str().unwrap().to_string();
    let mut rotated = doc(&did, &ed_mk(32));
    if drop {
        let key = format!("{did}#key-2");
        rotated["verificationMethod"][0]["id"] = json!(key);
        rotated["authentication"] = json!([key]);
        rotated["assertionMethod"] = json!([key]);
    }
    w.append(
        t("2026-01-01T00:00:00Z"),
        params(json!({})),
        rotated,
        &cz_identity::Signer::Ed25519(&ed(1)),
        &mut rng(1),
        |_| {},
    )
    .unwrap();
    verify(&w.to_jsonl()).unwrap()
}

fn ed_key(m: &cz_identity::VerificationMethod) -> ed25519_dalek::VerifyingKey {
    match &m.key {
        PublicKey::Ed25519(k) => *k,
        PublicKey::Composite(k) => *k.ed25519(),
    }
}

// @tg: verifies:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation#Diploma signed before rotation]]
#[test]
fn created_clock_diploma_signed_before_rotation() {
    for drop in [false, true] {
        let log = issuer(drop);
        let diploma = b"diploma 2025";
        let sig = ed(31).sign(diploma);
        let k = key_at_creation(
            &log,
            "#key-1",
            t("2025-05-01T00:00:00Z"),
            t("2027-01-15T00:00:00Z"),
        )
        .unwrap();
        assert!(ed_key(&k.method).verify_strict(diploma, &sig).is_ok());
        assert_eq!(k.method.key, PublicKey::Ed25519(ed(31).verifying_key()));
        assert_eq!(k.issuer_key_valid_at, t("2025-05-01T00:00:00Z"));
        assert!(
            k.issuer_key_rotated,
            "issuer-key-rotated holds (drop = {drop})"
        );
    }
    // A proof made after the rotation uses the new key and is not flagged.
    let log = issuer(false);
    let k = key_at_creation(
        &log,
        "#key-1",
        t("2026-02-01T00:00:00Z"),
        t("2027-01-15T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(k.method.key, PublicKey::Ed25519(ed(32).verifying_key()));
    assert!(!k.issuer_key_rotated);
}

// @tg: verifies:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation#Sub-grant presented after its issuer rotated]]
#[test]
fn created_clock_sub_grant_presented_after_rotation() {
    // Signed with K1 at created 10 (2025-05-01), K2 from 20 (2026-01-01), first presented at 30.
    let log = issuer(true);
    let k = key_at_creation(
        &log,
        "#key-1",
        t("2025-05-01T00:00:00Z"),
        t("2027-01-15T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(k.method.key, PublicKey::Ed25519(ed(31).verifying_key()));
    // The method the proof names did not exist at 10 under its new id.
    assert_eq!(
        key_at_creation(
            &log,
            "#key-2",
            t("2025-05-01T00:00:00Z"),
            t("2027-01-15T00:00:00Z")
        ),
        Err(IdentityError::KeyNotValidAtTime)
    );
}

// @tg: verifies:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation#Future-dated proof]]
#[test]
fn created_clock_future_dated_proof() {
    let log = issuer(false);
    assert_eq!(
        key_at_creation(
            &log,
            "#key-1",
            t("2027-02-01T00:00:00Z"),
            t("2027-01-15T00:00:00Z")
        ),
        Err(IdentityError::ProofCreatedInFuture)
    );
    let receipt = t("2027-01-15T00:00:00Z");
    assert_eq!(proof_time(receipt, receipt), Ok(receipt));
    assert_eq!(
        proof_time(receipt.saturating_add_secs(1), receipt),
        Err(IdentityError::ProofCreatedInFuture)
    );
}
