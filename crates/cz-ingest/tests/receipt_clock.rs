//! The receipt clock through ingest (identity-resolution "Messages verify against the key valid at
//! receipt", m2-tsp-identity design D3): the author's key is the one valid at the node time of
//! receipt, the result is stored with that time, and later rotations never change it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_ingest::DidSource;

const D01: &str = "2027-01-01T00:00:00Z";
const D10: &str = "2027-01-10T00:00:00Z";
const D15: &str = "2027-01-15T00:00:00Z";
const D20: &str = "2027-01-20T00:00:00Z";
const D25: &str = "2027-01-25T00:00:00Z";
const D30: &str = "2027-01-30T00:00:00Z";

fn import(env: &Env, log: &cz_identity::LogWriter, when: &str) {
    env.import(
        &DidSource::Webvh {
            log: &log.to_jsonl(),
            witness: None,
        },
        at(when),
    );
}

// @tg: verifies:: [[openspec:identity-resolution#Messages verify against the key valid at receipt#Earlier signature survives rotation]]
#[test]
fn receipt_clock_earlier_signature_survives_rotation() {
    let env = Env::new();
    // K1 (seed 21) from Jan 1; the rotation to K2 (seed 22) is published only later.
    let before = webvh_log(&[(D01, 21)]);
    let did = log_did(&before);
    import(&env, &before, D01);
    let inputs = open_builder().relationship(&did).build().unwrap();
    let m = set(msg(&did, "create", &["thread"]), "dateCreated", D10);
    let cid = admitted(&env.ingest_at(signed(&as_did(&did, 21), &m, None), &inputs, at(D10)));
    let rec = cz_ingest::inspect::record(&env.store, &cid)
        .unwrap()
        .unwrap();
    assert_eq!(rec.author_signature.as_deref(), Some("verified"));
    assert_eq!(rec.signature_verified_at, Some(at(D10).0));

    // The author rotates to K2 at valid time 20; the owner store learns it at node time 25.
    let after = webvh_log(&[(D01, 21), (D20, 22)]);
    assert_eq!(log_did(&after), did);
    import(&env, &after, D25);
    let again = cz_ingest::inspect::record(&env.store, &cid)
        .unwrap()
        .unwrap();
    assert_eq!(
        again, rec,
        "a stored result never changes when keys rotate later"
    );
    assert_eq!(again.signature_verified_at, Some(at(D10).0));
}

// @tg: verifies:: [[openspec:identity-resolution#Messages verify against the key valid at receipt#Later signature with the old key]]
#[test]
fn receipt_clock_later_signature_with_the_old_key_is_refused() {
    let env = Env::new();
    let log = webvh_log(&[(D01, 21), (D20, 22)]);
    let did = log_did(&log);
    import(&env, &log, D25);
    let inputs = open_builder().relationship(&did).build().unwrap();
    let m = set(msg(&did, "create", &["thread"]), "dateCreated", D30);
    let out = env.ingest_at(signed(&as_did(&did, 21), &m, None), &inputs, at(D30));
    assert_eq!(refused_rule(&out), "author-signature");
    // K2 is the key at node time 30.
    let ok = env.ingest_at(signed(&as_did(&did, 22), &m, None), &inputs, at(D30));
    let cid = admitted(&ok);
    let rec = cz_ingest::inspect::record(&env.store, &cid)
        .unwrap()
        .unwrap();
    assert_eq!(rec.signature_verified_at, Some(at(D30).0));
}

// @tg: verifies:: [[openspec:identity-resolution#Messages verify against the key valid at receipt#Backdated message]]
#[test]
fn receipt_clock_backdated_message_is_judged_at_receipt() {
    let env = Env::new();
    let log = webvh_log(&[(D01, 21), (D20, 22)]);
    let did = log_did(&log);
    import(&env, &log, D25);
    let inputs = open_builder().relationship(&did).build().unwrap();
    // Signed with K1 and claiming dateCreated 15, when K1 was still valid: the claim is ignored.
    let m = set(msg(&did, "create", &["thread"]), "dateCreated", D15);
    let out = env.ingest_at(signed(&as_did(&did, 21), &m, None), &inputs, at(D30));
    assert_eq!(refused_rule(&out), "author-signature");
}
