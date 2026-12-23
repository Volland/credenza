//! Log verification rules beyond the vendored vectors: the hash chain, authorization, version
//! numbering, deactivation, portability, bounds and the DID being resolved.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, Limits, Signer, VerifyOptions, WebvhLog, reason};
use serde_json::{Value, json};

const T0: &str = "2027-01-01T00:00:00Z";
const T1: &str = "2027-02-01T00:00:00Z";
const T2: &str = "2027-03-01T00:00:00Z";

fn err(log: &[u8]) -> IdentityError {
    verify(log).unwrap_err()
}

fn bad(entry: usize, reason: &'static str) -> IdentityError {
    IdentityError::LogInvalid { entry, reason }
}

// @tg: verifies:: [[openspec:identity-resolution#did:webvh logs are verified in full#Broken chain]]
#[test]
fn broken_chain_fails_at_entry_3() {
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    append_ed(&mut w, 1, json!({}), T1);
    // Entry 3 carries a well-formed entry hash that is not the hash of entry 3 chained to entry
    // 2's versionId; it is signed as written, so only the chain is wrong.
    let state = w.last_state().unwrap().clone();
    let key = ed(1);
    w.append(
        t(T2),
        params(json!({})),
        state,
        &Signer::Ed25519(&key),
        &mut rng(1),
        |e| {
            let other = cz_identity::key_hash("not this entry");
            e.insert("versionId".into(), Value::from(format!("3-{other}")));
        },
    )
    .unwrap();
    assert_eq!(err(&w.to_jsonl()), bad(3, "hash-chain"));

    // An entry edited after signing breaks the chain too.
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    append_ed(&mut w, 1, json!({}), T1);
    append_ed(&mut w, 1, json!({}), T2);
    let mut lines = entries(&w.to_jsonl());
    lines[2]["state"]["alsoKnownAs"] = json!(["did:web:example.org"]);
    assert_eq!(err(&jsonl(&lines)), bad(3, "hash-chain"));
    // So does dropping an entry from the middle.
    let mut lines = entries(&w.to_jsonl());
    lines.remove(1);
    assert_eq!(err(&jsonl(&lines)), bad(2, "version-id"));
}

#[test]
fn verify_entry_signed_by_unlisted_key() {
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    append_ed(&mut w, 2, json!({}), T1);
    assert_eq!(err(&w.to_jsonl()), bad(2, reason::UNAUTHORIZED_KEY));
    // Without pre-rotation, a rotation is signed by the previous keys, so key 2 cannot add itself.
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    append_ed(&mut w, 2, json!({"updateKeys": [ed_mk(2)]}), T1);
    assert_eq!(err(&w.to_jsonl()), bad(2, reason::UNAUTHORIZED_KEY));
    // A proof whose signature does not verify.
    let w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    let mut lines = entries(&w.to_jsonl());
    let mut pv = lines[0]["proof"][0]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    pv.replace_range(5..6, if &pv[5..6] == "A" { "B" } else { "A" });
    lines[0]["proof"][0]["proofValue"] = Value::from(pv);
    assert_eq!(err(&jsonl(&lines)), bad(1, reason::PROOF));
}

#[test]
fn verify_no_entry_after_deactivation() {
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    append_ed(&mut w, 1, json!({"deactivated": true}), T1);
    assert!(verify(&w.to_jsonl()).unwrap().deactivated());
    append_ed(&mut w, 1, json!({"deactivated": false}), T2);
    assert_eq!(err(&w.to_jsonl()), bad(3, reason::DEACTIVATED));
}

fn moved(portable: bool, aka: bool) -> Vec<u8> {
    let mut w = standard(
        1,
        json!({"updateKeys": [ed_mk(1)], "portable": portable}),
        T0,
    );
    let old = w.last_state().unwrap()["id"].as_str().unwrap().to_string();
    let new = old.replace(":example.com", ":example.org");
    let mut state = doc(&new, &ed_mk(1));
    if aka {
        state["alsoKnownAs"] = json!([old]);
    }
    let key = ed(1);
    w.append(
        t(T1),
        params(json!({})),
        state,
        &Signer::Ed25519(&key),
        &mut rng(1),
        |_| {},
    )
    .unwrap();
    w.to_jsonl()
}

#[test]
fn verify_moves_need_portability_and_also_known_as() {
    let log = verify(&moved(true, true)).unwrap();
    assert!(log.did().ends_with(":example.org"));
    assert_eq!(err(&moved(false, true)), bad(2, reason::PORTABILITY));
    assert_eq!(err(&moved(true, false)), bad(2, reason::PORTABILITY));
    // `portable: true` after the first entry is refused, whatever came before.
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)], "portable": true}), T0);
    append_ed(&mut w, 1, json!({"portable": true}), T1);
    assert_eq!(err(&w.to_jsonl()), bad(2, reason::PORTABILITY));
    // `portable: false` later turns it off for good.
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)], "portable": true}), T0);
    append_ed(&mut w, 1, json!({"portable": false}), T1);
    assert!(
        !verify(&w.to_jsonl())
            .unwrap()
            .latest()
            .unwrap()
            .parameters
            .portable
    );
}

#[test]
fn verify_parameters_are_checked() {
    for (p, why) in [
        (
            json!({"updateKeys": [ed_mk(1)], "unknown": 1}),
            reason::PARAMETERS,
        ),
        (
            json!({"updateKeys": [ed_mk(1)], "ttl": -1}),
            reason::PARAMETERS,
        ),
        (
            json!({"updateKeys": [ed_mk(1)], "portable": "yes"}),
            reason::PARAMETERS,
        ),
        (json!({"updateKeys": ["z6MkNotAKey"]}), reason::PARAMETERS),
        (
            json!({"updateKeys": [ed_mk(1)], "witness": {"threshold": 1, "witnesses": []}}),
            reason::PARAMETERS,
        ),
        (
            json!({"updateKeys": [ed_mk(1)], "witness": {"threshold": 1, "witnesses": [{"id": "did:web:x.example"}]}}),
            reason::PARAMETERS,
        ),
    ] {
        let w = standard(1, p.clone(), T0);
        assert_eq!(err(&w.to_jsonl()), bad(1, why), "{p}");
    }
    // `scid` only in the first entry.
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    let scid = w.scid().to_string();
    append_ed(&mut w, 1, json!({"scid": scid}), T1);
    assert_eq!(err(&w.to_jsonl()), bad(2, reason::PARAMETERS));
    // `null` reads as the default (deprecated, accepted).
    let w = standard(
        1,
        json!({"updateKeys": [ed_mk(1)], "witness": null, "ttl": null}),
        T0,
    );
    let log = verify(&w.to_jsonl()).unwrap();
    assert_eq!(log.latest().unwrap().parameters.ttl, 3600);
}

#[test]
fn verify_bounds_and_shape() {
    let w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    let good = w.to_jsonl();
    let mut big = good.clone();
    big.resize(Limits::MAX_LOG_BYTES + 1, b' ');
    assert_eq!(err(&big), IdentityError::DocumentTooLarge);
    let huge_witness = vec![b' '; Limits::MAX_WITNESS_BYTES + 1];
    let mut w2 = standard(
        1,
        json!({"updateKeys": [ed_mk(1)], "witness": {"threshold": 1, "witnesses": [{"id": format!("did:key:{}", ed_mk(20))}]}}),
        T0,
    );
    append_ed(&mut w2, 1, json!({}), T1);
    let opts = VerifyOptions {
        now: now(),
        witness_proofs: Some(&huge_witness),
        did: None,
    };
    assert_eq!(
        WebvhLog::verify(&w2.to_jsonl(), &opts).unwrap_err(),
        IdentityError::DocumentTooLarge
    );
    assert_eq!(err(b""), bad(1, reason::EMPTY));
    assert_eq!(err(b"\n"), bad(1, reason::EMPTY));
    let mut blank = good.clone();
    blank.extend_from_slice(b"\n");
    assert_eq!(err(&blank), bad(2, reason::JSON));
    let mut extra = entries(&good);
    extra[0]["extra"] = json!(1);
    assert_eq!(err(&jsonl(&extra)), bad(1, reason::JSON));
    // The final newline is optional.
    assert!(verify(good.strip_suffix(b"\n").unwrap()).is_ok());
}

#[test]
fn verify_the_requested_did_must_appear() {
    let w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T0);
    let log = w.to_jsonl();
    let did = verify(&log).unwrap().did().to_string();
    let ok = VerifyOptions {
        now: now(),
        witness_proofs: None,
        did: Some(&did),
    };
    assert!(WebvhLog::verify(&log, &ok).is_ok());
    let other = did.replace("example.com", "example.net");
    let wrong = VerifyOptions {
        did: Some(&other),
        ..ok
    };
    assert_eq!(
        WebvhLog::verify(&log, &wrong).unwrap_err(),
        bad(1, reason::DID_MISMATCH)
    );
}

#[test]
fn verify_witness_threshold_counts_distinct_listed_witnesses() {
    let wid = |s: u8| format!("did:key:{}", ed_mk(s));
    let mut w = standard(
        1,
        json!({"updateKeys": [ed_mk(1)], "witness": {"threshold": 2, "witnesses": [{"id": wid(20)}, {"id": wid(21)}]}}),
        T0,
    );
    append_ed(&mut w, 1, json!({}), T1);
    let v2 = w.last_version_id().unwrap().to_string();
    let wp = |seed: u8, vid: &str| {
        let k = ed(seed);
        cz_identity::LogWriter::witness_proof(vid, t(T1), &Signer::Ed25519(&k), &mut rng(seed))
            .unwrap()
    };
    let run = |file: Value| {
        let bytes = serde_json::to_vec(&file).unwrap();
        WebvhLog::verify(
            &w.to_jsonl(),
            &VerifyOptions {
                now: now(),
                witness_proofs: Some(&bytes),
                did: None,
            },
        )
    };
    // Proofs on the latest entry approve every earlier entry.
    assert!(run(json!([wp(20, &v2), wp(21, &v2)])).is_ok());
    // The same witness twice counts once; an unlisted witness counts for nothing.
    assert_eq!(
        run(json!([wp(20, &v2), wp(20, &v2)])).unwrap_err(),
        bad(1, "witness")
    );
    assert_eq!(
        run(json!([wp(20, &v2), wp(22, &v2)])).unwrap_err(),
        bad(1, "witness")
    );
    // Proofs on an unknown versionId are ignored.
    let unknown = format!("3-{}", cz_identity::key_hash("x"));
    assert_eq!(
        run(json!([wp(20, &v2), wp(21, &unknown)])).unwrap_err(),
        bad(1, "witness")
    );
}
