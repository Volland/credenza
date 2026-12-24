//! Hybrid verification methods (identity-resolution "Verification methods are hybrid", design D1):
//! composite authentication and assertion keys, an X-Wing key agreement key, pinned codes, and
//! pinned suites that stay verifiable.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_crypto::composite::{CODES, PRIVATE_USE, key_frame_codes};
use cz_crypto::seal::SealPrivateKey;
use cz_identity::{
    IdentityError, OwnerLog, OwnerLogInput, PINNED_SUITES, PublicKey, SuiteClass, SuitePin,
    SuiteRegistry, SuiteStatus, XWING_PUB_CODE, classical_keys, hybrid_keys, key_at,
    xwing_from_multikey, xwing_multikey,
};
use serde_json::json;

fn xwing(seed: u8) -> SealPrivateKey {
    SealPrivateKey::from_seed(&[seed; 32])
}

fn owner() -> OwnerLog {
    let update = composite(1);
    let assertion = composite(2).public_key();
    let (log, _next) = OwnerLog::create_hybrid(
        &OwnerLogInput {
            location: "owner.example.com:alice",
            version_time: t("2027-01-01T00:00:00Z"),
            update_key: &update,
            assertion_key: &assertion,
        },
        &xwing(3).public_key(),
        &mut rng(5),
    )
    .unwrap();
    log
}

/// The multicodec of a single-frame Multikey (the X-Wing key): its leading uvarint.
fn leading_code(mk: &str) -> u64 {
    let raw = bs58::decode(mk.strip_prefix('z').unwrap())
        .into_vec()
        .unwrap();
    let (mut v, mut shift) = (0u64, 0);
    for b in raw {
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    v
}

// @tg: verifies:: [[openspec:identity-resolution#Verification methods are hybrid#New owner document]]
#[test]
fn hybrid_methods_new_owner_document() {
    let log = owner();
    let doc = log.verified().latest().unwrap().document.clone();
    let did = doc["id"].as_str().unwrap();
    assert_eq!(doc["authentication"].as_array().unwrap().len(), 1);
    assert_eq!(doc["assertionMethod"], doc["authentication"]);
    assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 1);
    let keys = hybrid_keys(&doc).unwrap();
    assert_eq!(keys.authentication.id, format!("{did}#key-1"));
    assert_eq!(keys.key_agreement_id, format!("{did}#key-2"));
    assert_eq!(keys.key_agreement, xwing(3).public_key());
    let PublicKey::Composite(k) = &keys.authentication.key else {
        panic!("authentication key is not composite")
    };
    assert_eq!(k, &composite(2).public_key());
    // Both are multibase base58btc Multikeys with the pinned codes, none in the private-use range.
    let vms = doc["verificationMethod"].as_array().unwrap();
    let auth_mk = vms[0]["publicKeyMultibase"].as_str().unwrap();
    let ka_mk = vms[1]["publicKeyMultibase"].as_str().unwrap();
    assert!(auth_mk.starts_with('z') && ka_mk.starts_with('z'));
    assert_eq!(
        key_frame_codes(auth_mk).unwrap(),
        [CODES.ml_dsa_65_pub, CODES.ed25519_pub]
    );
    assert_eq!(leading_code(ka_mk), XWING_PUB_CODE);
    assert_eq!(XWING_PUB_CODE, 0x120e);
    assert!(!PRIVATE_USE.contains(&XWING_PUB_CODE));
    assert!(CODES.private_use().is_empty());
    // Author signatures still find the composite assertion key, also after a reload.
    let reloaded = OwnerLog::from_jsonl(&log.to_jsonl(), now()).unwrap();
    assert!(matches!(
        key_at(reloaded.verified(), now()).unwrap().key,
        PublicKey::Composite(_)
    ));
}

#[test]
fn hybrid_methods_xwing_multikeys_are_strict() {
    let pk = xwing(9).public_key();
    let mk = xwing_multikey(&pk);
    assert_eq!(xwing_from_multikey(&mk), Some(pk));
    // A composite or Ed25519 key is not an X-Wing key, and vice versa.
    assert_eq!(xwing_from_multikey(&composite_mk(1)), None);
    assert_eq!(xwing_from_multikey(&ed_mk(1)), None);
    assert_eq!(
        cz_identity::composite_multikey(&composite(1).public_key()),
        composite_mk(1)
    );
    // Non-canonical or truncated encodings are refused.
    assert_eq!(xwing_from_multikey(&mk[..mk.len() - 1]), None);
    assert_eq!(xwing_from_multikey(&format!("u{}", &mk[1..])), None);
}

// @tg: verifies:: [[openspec:identity-resolution#Verification methods are hybrid#Classical-only peer]]
#[test]
fn hybrid_methods_classical_only_peer() {
    let did = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:example.com:bob";
    let classical = doc(did, &ed_mk(4));
    assert_eq!(
        hybrid_keys(&classical).unwrap_err(),
        IdentityError::NoHybridKeys
    );
    // Its classical credential proofs still verify as classical.
    let keys = classical_keys(&classical);
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key, PublicKey::Ed25519(ed(4).verifying_key()));
    let registry = SuiteRegistry::pinned();
    assert_eq!(
        registry.verifiable("eddsa-rdfc-2022").unwrap().class,
        SuiteClass::Classical
    );
    // Composite keys without key agreement, or key agreement without a composite key: no.
    let mut no_ka = doc(did, &composite_mk(5));
    assert_eq!(
        hybrid_keys(&no_ka).unwrap_err(),
        IdentityError::NoHybridKeys
    );
    no_ka["verificationMethod"].as_array_mut().unwrap().push(
        json!({"id": format!("{did}#ka"), "type": "Multikey", "controller": did,
                     "publicKeyMultibase": xwing_multikey(&xwing(6).public_key())}),
    );
    no_ka["keyAgreement"] = json!(["#ka"]);
    assert!(hybrid_keys(&no_ka).is_ok());
    let mut ed_auth = no_ka.clone();
    ed_auth["verificationMethod"][0]["publicKeyMultibase"] = json!(ed_mk(5));
    assert_eq!(
        hybrid_keys(&ed_auth).unwrap_err(),
        IdentityError::NoHybridKeys
    );
}

// @tg: verifies:: [[openspec:identity-resolution#Verification methods are hybrid#Retired draft suite]]
#[test]
fn hybrid_methods_retired_draft_suite_stays_verifiable() {
    // Every suite an earlier release pinned is still verifiable.
    let registry = SuiteRegistry::pinned();
    for id in [
        "eddsa-jcs-2022",
        "eddsa-rdfc-2022",
        "mldsa65-rdfc-2024",
        "credenza-composite-jcs-v1",
    ] {
        assert!(registry.verifiable(id).is_some(), "{id}");
    }
    assert!(PINNED_SUITES.iter().all(|p| !p.pinned_by.is_empty()));
    // A release that replaces an ML-DSA suite keeps the old pin, marked retired: proofs under it
    // verify as before, and new keys and proofs use only the current id.
    let pins = [
        SuitePin {
            id: "mldsa65-rdfc-2024",
            class: SuiteClass::PostQuantum,
            status: SuiteStatus::Retired,
            pinned_by: "m1-storage-ingest",
        },
        SuitePin {
            id: "mldsa65-rdfc-2026",
            class: SuiteClass::PostQuantum,
            status: SuiteStatus::Current,
            pinned_by: "a later release",
        },
    ];
    let later = SuiteRegistry::new(&pins);
    assert_eq!(
        later.verifiable("mldsa65-rdfc-2024").unwrap().status,
        SuiteStatus::Retired
    );
    assert_eq!(
        later.current(SuiteClass::PostQuantum),
        Some("mldsa65-rdfc-2026")
    );
    assert_eq!(later.verifiable("mldsa44-rdfc-2024"), None);
    assert_eq!(
        registry.current(SuiteClass::Composite),
        Some(cz_identity::COMPOSITE_JCS_V1)
    );
}
