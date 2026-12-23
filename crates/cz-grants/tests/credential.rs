//! Task 4.1: `CredenzaGrant` credentials — closed fields, the grants context, one composite proof,
//! and an id that is the multihash of the JCS form.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_grants::{GrantCredential, GrantRefusal, grant_id};
use cz_model::{Action, Stage};
use serde_json::json;
use sha2::{Digest as _, Sha256};

// @tg: verifies:: [[openspec:grant-lifecycle#Grants are CredenzaGrant credentials#Well-formed grant]]
#[test]
fn credential_well_formed_grant() {
    let o = owner();
    let a = agent_a();
    let v = grant(
        &o,
        &a.did,
        scope(&["notes"], &[Action::Read, Action::Create], 1),
        None,
    );
    assert_eq!(v["type"], json!(["VerifiableCredential", "CredenzaGrant"]));
    assert_eq!(
        v["@context"],
        json!([
            "https://www.w3.org/ns/credentials/v2",
            "urn:credenza:context:grants:v1"
        ])
    );
    assert_eq!(v["credentialSubject"]["id"], json!(a.did));
    assert_eq!(v["scope"]["protocolPath"], json!(["notes"]));
    assert_eq!(v["scope"]["actions"], json!(["read", "create"]));
    assert_eq!(v["scope"]["validFrom"], json!("2027-01-01T00:00:00Z"));
    assert_eq!(v["scope"]["mayDelegate"], json!(1));
    let proof = v["proof"].as_object().expect("a single proof object");
    assert_eq!(proof["type"], json!("DataIntegrityProof"));
    assert_eq!(proof["cryptosuite"], json!("credenza-composite-jcs-v1"));
    // The id is the sha2-256 multihash of the JCS bytes, base58btc.
    let jcs = cz_crypto::jcs::canonicalize_value(&v).unwrap();
    let mut mh = vec![0x12, 0x20];
    mh.extend_from_slice(&Sha256::digest(&jcs));
    let expected = format!("z{}", bs58::encode(mh).into_string());
    let parsed = GrantCredential::from_value(v.clone()).unwrap();
    assert_eq!(parsed.id, expected);
    assert_eq!(grant_id(&jcs), expected);
    assert!(parsed.id.starts_with("zQm"));
    // Re-serialized with other key order and whitespace: the same id.
    let pretty = serde_json::to_vec_pretty(&v).unwrap();
    assert_eq!(GrantCredential::parse(&pretty).unwrap().id, expected);
    // And the owner's write of it is admitted.
    let env = Env::new();
    admitted(&env.send(grant_msg(&o, &v, None), &base(), T0));
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grants are CredenzaGrant credentials#Unknown scope field]]
#[test]
fn credential_unknown_scope_field() {
    let o = owner();
    let mut c = credential(
        &o.did,
        &agent_a().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    )
    .to_value();
    c["scope"]["admin"] = json!(true);
    let v = cz_grants::sign_document(
        &c,
        &o.key,
        &o.vm(),
        CREATED,
        cz_grants::proof::ASSERTION,
        &mut rng(3),
    )
    .unwrap();
    match GrantCredential::from_value(v.clone()) {
        Err(GrantRefusal::Malformed { reason }) => assert!(reason.contains("admin"), "{reason}"),
        other => panic!("{other:?}"),
    }
    let env = Env::new();
    match env.send(grant_msg(&o, &v, None), &base(), T0) {
        cz_ingest::IngestOutcome::Refused {
            stage, rule, error, ..
        } => {
            assert_eq!(stage, Stage::Admission);
            assert_eq!(rule, "grant-malformed");
            assert!(error.unwrap().contains("admin"));
        }
        other => panic!("{other:?}"),
    }
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grants are CredenzaGrant credentials#Classical-only proof]]
#[test]
fn credential_classical_only_proof() {
    let o = owner();
    let mut v = credential(
        &o.did,
        &agent_a().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    )
    .to_value();
    v["proof"] = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-rdfc-2022",
        "created": CREATED,
        "verificationMethod": o.vm(),
        "proofPurpose": "assertionMethod",
        "proofValue": "z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk9czhSePTFehP8c3PGfb6a22gkfUKKiJKJyBqmeqMbrWbn",
    });
    assert_eq!(
        GrantCredential::from_value(v.clone()),
        Err(GrantRefusal::Malformed {
            reason: "ProofTooWeak".into()
        })
    );
    let env = Env::new();
    let out = env.send(grant_msg(&o, &v, None), &base(), T0);
    assert_eq!(
        refused(&out),
        ("grant-malformed".into(), Some("ProofTooWeak".into()))
    );
}

#[test]
fn credential_closed_fields_and_one_proof() {
    let o = owner();
    let a = agent_a();
    let good = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    let malformed = |v: serde_json::Value| match GrantCredential::from_value(v) {
        Err(GrantRefusal::Malformed { reason }) => reason,
        other => panic!("{other:?}"),
    };
    // Unknown top-level field.
    let mut v = good.clone();
    v["id"] = json!("urn:uuid:1");
    assert!(malformed(v).contains("id"));
    // Two proofs.
    let mut v = good.clone();
    v["proof"] = json!([good["proof"].clone(), good["proof"].clone()]);
    assert!(malformed(v).contains("exactly one"));
    // No proof.
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("proof");
    assert_eq!(malformed(v), "proof missing");
    // Wrong context, wrong type, null, bad instant, unknown kind.
    let mut v = good.clone();
    v["@context"] = json!(["https://www.w3.org/ns/credentials/v2"]);
    assert!(malformed(v).contains("@context"));
    let mut v = good.clone();
    v["type"] = json!(["VerifiableCredential"]);
    assert!(malformed(v).contains("type"));
    let mut v = good.clone();
    v["parent"] = serde_json::Value::Null;
    assert_eq!(malformed(v), "null field");
    let mut v = good.clone();
    v["scope"]["validFrom"] = json!("2027-01-01");
    assert!(malformed(v).contains("validFrom"));
    let mut v = good.clone();
    v["kind"] = json!("admin");
    assert!(malformed(v).contains("admin"));
    let mut v = good;
    v["scope"]["actions"] = json!(["fly"]);
    assert!(malformed(v).contains("fly"));
}
