//! Issuer proofs at ingest on the creation clock (identity-resolution "Credential proofs verify
//! against the key valid at creation", m2-tsp-identity design D3): the key valid at the proof's
//! `created`, never later than receipt, stored as `issuerKeyValidAt` beside the proof result.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_ingest::inspect;
use serde_json::{Value, json};

fn issuer() -> String {
    let mk = cz_identity::composite_multikey(&composite(40).public_key());
    format!("did:key:{mk}")
}

fn results(env: &Env, cid: &cz_store::Cid) -> Vec<Value> {
    inspect::record(&env.store, cid)
        .unwrap()
        .unwrap()
        .proof_results
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}

#[test]
fn created_clock_issuer_key_valid_at_is_stored() {
    let env = Env::new();
    let vc = credential(&issuer(), None);
    let vc = with_proofs(&vc, vec![eddsa_proof(&vc, 40), mldsa_proof(&vc, 40)]);
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs()));
    let created = cz_identity::Timestamp::from_rfc3339("2027-01-01T00:00:00Z")
        .unwrap()
        .unix_millis();
    for r in results(&env, &cid) {
        assert_eq!(r["check"], "verified");
        assert_eq!(r[cz_identity::ISSUER_KEY_VALID_AT], json!(created));
        assert_eq!(r["issuerKeyRotated"], json!(false));
    }
}

#[test]
fn created_clock_future_dated_issuer_proof_fails() {
    let env = Env::new();
    let vc = credential(&issuer(), None);
    let mut p = eddsa_proof(&vc, 40);
    // After receipt (T0 is 2027-01-15T08:00:00Z): the proof is failed, the credential refused.
    p["created"] = json!("2027-02-01T00:00:00Z");
    let vc = with_proofs(&vc, vec![p]);
    let out = env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs());
    assert_eq!(refused_rule(&out), "credential-proof-failed");
}
