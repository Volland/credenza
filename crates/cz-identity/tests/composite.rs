//! The adr:0023 extension (m1-storage-ingest task 4.3): owner logs in
//! `did:webvh:1.0+credenza-composite-v1` with composite keys and `credenza-composite-jcs-v1`
//! proofs, both halves required, beside standard logs in the same verifier.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_crypto::composite::decode_composite_signature;
use cz_identity::{
    COMPOSITE_JCS_V1, IdentityError, LogMethod, LogWriter, METHOD_COMPOSITE, NextKeys, OwnerLog,
    OwnerLogInput, PublicKey, Signer, key_at,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

const T0: &str = "2027-01-01T00:00:00Z";
const T1: &str = "2027-02-01T00:00:00Z";

fn owner() -> (OwnerLog, NextKeys) {
    let update = composite(1);
    let assertion = composite(2).public_key();
    OwnerLog::create(
        &OwnerLogInput {
            location: "owner.example.com:alice",
            version_time: t(T0),
            update_key: &update,
            assertion_key: &assertion,
        },
        &mut rng(5),
    )
    .unwrap()
}

/// Flip one byte of the ML-DSA-65 half (`ml`) or the Ed25519 half of a composite proofValue.
fn break_half(proof_value: &str, ml: bool) -> String {
    let mut sig = decode_composite_signature(proof_value).unwrap();
    if ml {
        sig.ml_dsa_65[100] ^= 0x01;
    } else {
        sig.ed25519[10] ^= 0x01;
    }
    sig.encode()
}

// @tg: verifies:: [[openspec:identity-resolution#Owner DIDs use the composite log extension#New owner log]]
#[test]
fn composite_new_owner_log_uses_the_extension() {
    let (owner, _next) = owner();
    let jsonl = owner.to_jsonl();
    let first = &entries(&jsonl)[0];
    assert_eq!(first["parameters"]["method"], json!(METHOD_COMPOSITE));
    for k in first["parameters"]["updateKeys"].as_array().unwrap() {
        let k = k.as_str().unwrap();
        assert_eq!(k, composite_mk(1));
        assert!(
            cz_crypto::composite::decode_composite_key(k, &cz_crypto::composite::CODES).is_ok()
        );
    }
    assert_eq!(first["proof"][0]["cryptosuite"], json!(COMPOSITE_JCS_V1));
    let log = verify(&jsonl).unwrap();
    assert_eq!(log.method(), LogMethod::Composite);
    assert_eq!(log.did(), owner.did());
    assert!(owner.did().ends_with(":owner.example.com:alice"));
    let vm = key_at(&log, t(T1)).unwrap();
    assert!(matches!(vm.key, PublicKey::Composite(ref k) if *k == composite(2).public_key()));
}

// @tg: verifies:: [[openspec:identity-resolution#Owner DIDs use the composite log extension#One half of an entry proof is invalid]]
#[test]
fn composite_one_half_of_an_entry_proof_invalid() {
    let (mut owner, next) = owner();
    owner.rotate(&next, t(T1), &mut rng(6)).unwrap();
    let good = entries(&owner.to_jsonl());
    assert!(verify(&jsonl(&good)).is_ok());
    for entry in [1usize, 2] {
        for ml in [true, false] {
            let mut lines = good.clone();
            let pv = lines[entry - 1]["proof"][0]["proofValue"]
                .as_str()
                .unwrap()
                .to_string();
            lines[entry - 1]["proof"][0]["proofValue"] = Value::from(break_half(&pv, ml));
            assert_eq!(
                verify(&jsonl(&lines)).unwrap_err(),
                IdentityError::LogInvalid {
                    entry,
                    reason: "composite-proof"
                },
                "entry {entry}, ML-DSA half broken: {ml}"
            );
        }
    }
}

// @tg: verifies:: [[openspec:identity-resolution#Owner DIDs use the composite log extension#Standard third-party log]]
#[test]
fn composite_verifier_accepts_standard_logs() {
    // A vendored eddsa-jcs-2022 vector and a standard fixture, through the same verifier.
    let vector =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/key-rotation/ts/did.jsonl");
    let log = verify(&fs::read(vector).unwrap()).unwrap();
    assert_eq!(log.method(), LogMethod::Standard);

    let w = standard(3, json!({"updateKeys": [ed_mk(3)]}), T0);
    let log = verify(&w.to_jsonl()).unwrap();
    assert_eq!(log.method(), LogMethod::Standard);
    let vm = key_at(&log, t(T1)).unwrap();
    assert!(matches!(vm.key, PublicKey::Ed25519(ref k) if *k == ed(3).verifying_key()));
}

#[test]
fn composite_extension_refuses_classical_proofs_and_keys() {
    // An extension log signed with eddsa-jcs-2022 by an Ed25519 key it does not list.
    let key = ed(4);
    let w = LogWriter::create(
        LogMethod::Composite,
        t(T0),
        params(json!({"updateKeys": [composite_mk(1)]})),
        doc("did:webvh:{SCID}:example.com", &composite_mk(1)),
        &Signer::Ed25519(&key),
        &mut rng(4),
        |_| {},
    )
    .unwrap();
    assert_eq!(
        verify(&w.to_jsonl()).unwrap_err(),
        IdentityError::LogInvalid {
            entry: 1,
            reason: "cryptosuite"
        }
    );
    // Ed25519 update keys are not admitted by the extension, nor composite keys by 1.0.
    let c = composite(1);
    let w = LogWriter::create(
        LogMethod::Composite,
        t(T0),
        params(json!({"updateKeys": [ed_mk(4)]})),
        doc("did:webvh:{SCID}:example.com", &ed_mk(4)),
        &Signer::Composite(&c),
        &mut rng(4),
        |_| {},
    )
    .unwrap();
    assert_eq!(
        verify(&w.to_jsonl()).unwrap_err(),
        IdentityError::LogInvalid {
            entry: 1,
            reason: "parameters"
        }
    );
    // Switching method mid-log is refused.
    let mut w = standard(3, json!({"updateKeys": [ed_mk(3)]}), T0);
    append_ed(&mut w, 3, json!({"method": METHOD_COMPOSITE}), T1);
    assert_eq!(
        verify(&w.to_jsonl()).unwrap_err(),
        IdentityError::LogInvalid {
            entry: 2,
            reason: "method"
        }
    );
}

#[test]
fn composite_witness_proofs_need_both_halves() {
    let witness = composite(20);
    let wid = format!("did:key:{}", composite_mk(20));
    let c = composite(1);
    let w = LogWriter::create(
        LogMethod::Composite,
        t(T0),
        params(json!({
            "updateKeys": [composite_mk(1)],
            "witness": {"threshold": 1, "witnesses": [{"id": wid}]},
        })),
        doc("did:webvh:{SCID}:example.com", &composite_mk(1)),
        &Signer::Composite(&c),
        &mut rng(1),
        |_| {},
    )
    .unwrap();
    let vid = w.last_version_id().unwrap().to_string();
    let proof =
        LogWriter::witness_proof(&vid, t(T0), &Signer::Composite(&witness), &mut rng(2)).unwrap();
    let run = |file: &Value| {
        let bytes = serde_json::to_vec(file).unwrap();
        cz_identity::WebvhLog::verify(
            &w.to_jsonl(),
            &cz_identity::VerifyOptions {
                now: now(),
                witness_proofs: Some(&bytes),
                did: None,
            },
        )
    };
    assert!(run(&json!([proof.clone()])).is_ok());
    let mut broken = proof.clone();
    let pv = broken["proof"][0]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    broken["proof"][0]["proofValue"] = Value::from(break_half(&pv, true));
    assert_eq!(
        run(&json!([broken])).unwrap_err(),
        IdentityError::LogInvalid {
            entry: 1,
            reason: "witness"
        }
    );
    // Without the witness file the log is refused.
    assert_eq!(
        verify(&w.to_jsonl()).unwrap_err(),
        IdentityError::LogInvalid {
            entry: 1,
            reason: "witness"
        }
    );
}
