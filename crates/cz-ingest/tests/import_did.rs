//! Owner-seeded author DIDs (record-ingest "Owners seed author DID documents"; identity-resolution
//! "Resolved documents are stored with valid time"; task 5.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_identity::IdentityError;
use cz_ingest::{DidSource, ImportOutcome, IngestError, OwnerSignature, import_did, vocab};
use cz_model::Stage;
use cz_store::tiramemsu::Value;

/// The `(record, validFrom, validUntil)` of each current version statement of `did`.
fn versions(env: &Env, did: &str) -> Vec<(String, Option<i64>, Option<i64>)> {
    let view = env.store.db().now();
    let s = view.encode(&Value::iri(did)).unwrap().unwrap();
    let p = view
        .encode(&Value::iri(vocab::DID_VERSION))
        .unwrap()
        .unwrap();
    let mut v: Vec<_> = view
        .triples(Some(s), Some(p), None)
        .unwrap()
        .into_iter()
        .map(|t| match view.decode(t.o).unwrap() {
            Value::Iri(i) => (i, t.v_from, t.v_to),
            other => panic!("{other:?}"),
        })
        .collect();
    v.sort_by_key(|x| x.1);
    v
}

fn imported(o: ImportOutcome) -> Vec<cz_store::Cid> {
    match o {
        ImportOutcome::Imported { records, .. } => records,
        other => panic!("{other:?}"),
    }
}

fn ms(s: &str) -> Option<i64> {
    Some(at(s).0)
}

// @tg: verifies:: [[openspec:record-ingest#Owners seed author DID documents#Seeded author's message verifies]]
#[test]
fn import_did_seeded_authors_message_verifies() {
    let env = Env::new();
    let log = webvh_log(&[(JAN, 21), (MAR, 22)]);
    let did = log_did(&log);
    assert_eq!(
        imported(env.import(
            &DidSource::Webvh {
                log: &log.to_jsonl(),
                witness: None
            },
            at(JUN)
        ))
        .len(),
        2
    );
    let alice = as_did(&did, 22);
    let inputs = open_builder().relationship(&did).build().unwrap();
    let cid = admitted(&env.ingest_at(
        signed(&alice, &msg(&did, "create", &["thread"]), None),
        &inputs,
        at(JUN),
    ));
    let r = cz_ingest::inspect::record(&env.store, &cid)
        .unwrap()
        .unwrap();
    assert_eq!(r.author_signature.as_deref(), Some("verified"));
    assert_eq!(r.verification_method, Some(format!("{did}#key-1")));
}

// @tg: verifies:: [[openspec:record-ingest#Owners seed author DID documents#Unknown author]]
#[test]
fn import_did_unknown_author_is_refused() {
    let env = Env::new();
    let b = bob();
    match env.ingest(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &open_inputs(),
    ) {
        cz_ingest::IngestOutcome::Refused {
            stage,
            rule,
            receipt,
            ..
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Admission, "author-unresolvable")
            );
            assert!(env.store.item(&receipt).unwrap().is_some());
        }
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:record-ingest#Owners seed author DID documents#Tampered log import]]
#[test]
fn import_did_tampered_log_stores_nothing() {
    let env = Env::new();
    let log = webvh_log(&[(JAN, 21), (MAR, 22)]).to_jsonl();
    let mut lines: Vec<serde_json::Value> = log
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    let pv = lines[1]["proof"][0]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = format!(
        "{}{}",
        &pv[..pv.len() - 2],
        if pv.ends_with('A') { "BB" } else { "AA" }
    );
    lines[1]["proof"][0]["proofValue"] = flipped.into();
    let mut tampered = Vec::new();
    for l in &lines {
        tampered.extend_from_slice(&serde_json::to_vec(l).unwrap());
        tampered.push(b'\n');
    }
    let t = env.store.last_t().unwrap();
    let source = DidSource::Webvh {
        log: &tampered,
        witness: None,
    };
    let sig = env.owner_sig(&source);
    let err = import_did(
        &env.store,
        &OwnerSignature {
            signer: &env.owner.did,
            signature: &sig,
        },
        &source,
        at(JUN),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            IngestError::Identity(IdentityError::LogInvalid { entry: 2, .. })
        ),
        "{err:?}"
    );
    assert_eq!(env.store.last_t().unwrap(), t);
}

// @tg: verifies:: [[openspec:record-ingest#Owners seed author DID documents#Import by a non-owner]]
#[test]
fn import_did_by_a_non_owner_is_refused() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let source = DidSource::Peer(&carol().did);
    let sig = b
        .key
        .sign(&cz_ingest::import_request(&source), &mut rng(5))
        .unwrap();
    let out = import_did(
        &env.store,
        &OwnerSignature {
            signer: &b.did,
            signature: &sig,
        },
        &source,
        T0,
    )
    .unwrap();
    match out {
        ImportOutcome::Refused {
            stage,
            rule,
            receipt,
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Admission, "import-not-owner")
            );
            assert!(env.store.item(&receipt).unwrap().is_some());
        }
        other => panic!("{other:?}"),
    }
    // The owner VID with a signature that is not the owner's is refused too.
    let out = import_did(
        &env.store,
        &OwnerSignature {
            signer: &env.owner.did,
            signature: &sig,
        },
        &source,
        T0,
    )
    .unwrap();
    assert!(
        matches!(out, ImportOutcome::Refused { ref rule, .. } if rule == "author-signature"),
        "{out:?}"
    );
}

// @tg: verifies:: [[openspec:identity-resolution#Resolved documents are stored with valid time#Three versions]]
#[test]
fn import_did_three_versions_with_valid_time() {
    let env = Env::new();
    let log = webvh_log(&[(JAN, 21), (MAR, 22), (JUN, 23)]);
    let did = log_did(&log);
    let recs = imported(env.import(
        &DidSource::Webvh {
            log: &log.to_jsonl(),
            witness: None,
        },
        at(SEP),
    ));
    assert_eq!(recs.len(), 3);
    let v = versions(&env, &did);
    let spans: Vec<_> = v.iter().map(|x| (x.1, x.2)).collect();
    assert_eq!(
        spans,
        vec![(ms(JAN), ms(MAR)), (ms(MAR), ms(JUN)), (ms(JUN), None)]
    );
    let iris: Vec<_> = recs.iter().map(cz_store::vocab::record_iri).collect();
    assert_eq!(v.iter().map(|x| x.0.clone()).collect::<Vec<_>>(), iris);
    // Each version is a record under credenza:dids.
    for c in &recs {
        let r = cz_ingest::inspect::record(&env.store, c).unwrap().unwrap();
        assert_eq!(r.protocol.as_deref(), Some(vocab::DIDS_PROTOCOL));
    }
}

/// `key_at` through ingest: the key valid at each node time is the one that verifies.
#[test]
fn import_did_three_version_key_at() {
    let env = Env::new();
    let log = webvh_log(&[(JAN, 21), (MAR, 22), (JUN, 23)]);
    let did = log_did(&log);
    env.import(
        &DidSource::Webvh {
            log: &log.to_jsonl(),
            witness: None,
        },
        at(SEP),
    );
    let inputs = open_builder().relationship(&did).build().unwrap();
    let cases = [
        ("2027-02-01T00:00:00Z", 21u8),
        ("2027-04-01T00:00:00Z", 22),
        ("2027-07-01T00:00:00Z", 23),
    ];
    for (when, good) in cases {
        for seed in [21u8, 22, 23] {
            let p = as_did(&did, seed);
            let m = set(msg(&did, "create", &["thread"]), "dateCreated", when);
            let out = env.ingest_at(signed(&p, &m, None), &inputs, at(when));
            if seed == good {
                admitted(&out);
            } else {
                assert_eq!(refused_rule(&out), "author-signature", "{when} key {seed}");
            }
        }
    }
}

// @tg: verifies:: [[openspec:identity-resolution#Resolved documents are stored with valid time#Refresh appends]]
#[test]
fn import_did_refresh_appends() {
    let env = Env::new();
    let three = webvh_log(&[(JAN, 21), (MAR, 22), (JUN, 23)]);
    let did = log_did(&three);
    env.import(
        &DidSource::Webvh {
            log: &three.to_jsonl(),
            witness: None,
        },
        at(JUN),
    );
    let four = webvh_log(&[(JAN, 21), (MAR, 22), (JUN, 23), (SEP, 24)]);
    assert_eq!(log_did(&four), did);
    let added = imported(env.import(
        &DidSource::Webvh {
            log: &four.to_jsonl(),
            witness: None,
        },
        at("2027-10-01T00:00:00Z"),
    ));
    assert_eq!(added.len(), 1);
    let spans: Vec<_> = versions(&env, &did).iter().map(|x| (x.1, x.2)).collect();
    assert_eq!(
        spans,
        vec![
            (ms(JAN), ms(MAR)),
            (ms(MAR), ms(JUN)),
            (ms(JUN), ms(SEP)),
            (ms(SEP), None)
        ]
    );
    // The same log again adds nothing.
    assert!(
        imported(env.import(
            &DidSource::Webvh {
                log: &four.to_jsonl(),
                witness: None
            },
            at("2027-10-02T00:00:00Z")
        ))
        .is_empty()
    );
}

#[test]
fn import_did_rewritten_history_is_a_fork() {
    let env = Env::new();
    let log = webvh_log(&[(JAN, 21), (MAR, 22)]);
    let did = log_did(&log);
    env.import(
        &DidSource::Webvh {
            log: &log.to_jsonl(),
            witness: None,
        },
        at(JUN),
    );
    // Same genesis, different second entry.
    let forked = webvh_log(&[(JAN, 21), (MAR, 29)]);
    assert_eq!(log_did(&forked), did);
    let source = DidSource::Webvh {
        log: &forked.to_jsonl(),
        witness: None,
    };
    let sig = env.owner_sig(&source);
    let err = import_did(
        &env.store,
        &OwnerSignature {
            signer: &env.owner.did,
            signature: &sig,
        },
        &source,
        at(SEP),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            IngestError::Identity(IdentityError::LogForked { entry: 2 })
        ),
        "{err:?}"
    );
    let receipts = env
        .store
        .items()
        .unwrap()
        .into_iter()
        .filter(|i| env.store.item(i).unwrap().unwrap().kind == cz_store::ItemKind::Receipt)
        .count();
    assert_eq!(receipts, 1);
    assert_eq!(versions(&env, &did).len(), 2);
}

#[test]
fn import_did_peer_author_and_owner_bootstrap() {
    let env = Env::new();
    // The owner's own did:peer:2 was imported by Env::new (bootstrap from the identifier itself).
    assert_eq!(
        versions(&env, &env.owner.did),
        vec![(
            cz_store::vocab::record_iri(&cz_store::Cid::of(env.owner.did.as_bytes())),
            None,
            None
        )]
    );
    let b = bob();
    env.import_peer(&b.did);
    admitted(&env.ingest(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &open_inputs(),
    ));
    // An invalid did:peer:2 is refused without storing anything.
    let source = DidSource::Peer("did:peer:2.Xnope");
    let sig = env.owner_sig(&source);
    let err = import_did(
        &env.store,
        &OwnerSignature {
            signer: &env.owner.did,
            signature: &sig,
        },
        &source,
        T0,
    )
    .unwrap_err();
    assert!(matches!(err, IngestError::DidInvalid { .. }), "{err:?}");
}
