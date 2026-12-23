//! Pre-rotation (m1-storage-ingest task 4.2): a stolen current key cannot rotate the DID, and
//! owner DIDs always commit to next keys.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, OwnerLog, OwnerLogInput, composite_multikey, key_hash, reason};
use serde_json::json;

const T0: &str = "2027-01-01T00:00:00Z";
const T1: &str = "2027-02-01T00:00:00Z";
const T2: &str = "2027-03-01T00:00:00Z";

fn err(log: &[u8]) -> IdentityError {
    verify(log).unwrap_err()
}

/// Entry 1 signed by key 1, committing to key 2.
fn committed() -> cz_identity::LogWriter {
    standard(
        1,
        json!({"updateKeys": [ed_mk(1)], "nextKeyHashes": [ed_hash(2)]}),
        T0,
    )
}

// @tg: verifies:: [[openspec:identity-resolution#Pre-rotation is enforced#Stolen current key]]
#[test]
fn prerotation_stolen_current_key_cannot_rotate() {
    // The attacker holds key 1 and appends an entry signed by their own key 9.
    let mut w = committed();
    append_ed(
        &mut w,
        9,
        json!({"updateKeys": [ed_mk(9)], "nextKeyHashes": [ed_hash(9)]}),
        T1,
    );
    assert_eq!(
        err(&w.to_jsonl()),
        IdentityError::LogInvalid {
            entry: 2,
            reason: "pre-rotation"
        }
    );

    // Signed with the stolen key itself, keeping it in updateKeys: not committed either.
    let mut w = committed();
    append_ed(
        &mut w,
        1,
        json!({"updateKeys": [ed_mk(1)], "nextKeyHashes": [ed_hash(9)]}),
        T1,
    );
    assert_eq!(
        err(&w.to_jsonl()),
        IdentityError::LogInvalid {
            entry: 2,
            reason: "pre-rotation"
        }
    );

    // Omitting updateKeys to inherit the stolen key (vector negative-pre-rotation-omit-updatekeys).
    let mut w = committed();
    append_ed(&mut w, 1, json!({"nextKeyHashes": [ed_hash(9)]}), T1);
    assert_eq!(
        err(&w.to_jsonl()),
        IdentityError::LogInvalid {
            entry: 2,
            reason: "pre-rotation"
        }
    );

    // A committed key beside an uncommitted one: every key must be committed.
    let mut w = committed();
    append_ed(
        &mut w,
        2,
        json!({"updateKeys": [ed_mk(2), ed_mk(9)], "nextKeyHashes": [ed_hash(3)]}),
        T1,
    );
    assert_eq!(
        err(&w.to_jsonl()),
        IdentityError::LogInvalid {
            entry: 2,
            reason: "pre-rotation"
        }
    );

    // Omitting nextKeyHashes while pre-rotation is active.
    let mut w = committed();
    append_ed(&mut w, 2, json!({"updateKeys": [ed_mk(2)]}), T1);
    assert_eq!(
        err(&w.to_jsonl()),
        IdentityError::LogInvalid {
            entry: 2,
            reason: "pre-rotation"
        }
    );

    // The genuine rotation to the committed key verifies.
    let mut w = committed();
    append_ed(
        &mut w,
        2,
        json!({"updateKeys": [ed_mk(2)], "nextKeyHashes": [ed_hash(3)]}),
        T1,
    );
    let log = verify(&w.to_jsonl()).unwrap();
    assert_eq!(log.versions().len(), 2);
    assert_eq!(log.latest().unwrap().parameters.update_keys, vec![ed_mk(2)]);
}

#[test]
fn prerotation_committed_key_signs_its_own_entry() {
    // With pre-rotation active the entry is signed by its own (new) keys, not the previous ones.
    let mut w = committed();
    append_ed(
        &mut w,
        1,
        json!({"updateKeys": [ed_mk(2)], "nextKeyHashes": [ed_hash(3)]}),
        T1,
    );
    assert_eq!(
        err(&w.to_jsonl()),
        IdentityError::LogInvalid {
            entry: 2,
            reason: reason::UNAUTHORIZED_KEY
        }
    );
}

#[test]
fn prerotation_turned_off_then_previous_keys_sign() {
    // Entry 2 consumes the commitment and turns pre-rotation off; entry 3 follows the
    // non-pre-rotation rule: signed by the previous entry's keys.
    let mut w = committed();
    append_ed(
        &mut w,
        2,
        json!({"updateKeys": [ed_mk(2)], "nextKeyHashes": []}),
        T1,
    );
    append_ed(&mut w, 2, json!({"updateKeys": [ed_mk(4)]}), T2);
    let log = verify(&w.to_jsonl()).unwrap();
    assert!(!log.latest().unwrap().parameters.prerotation());
}

// @tg: verifies:: [[openspec:identity-resolution#Pre-rotation is enforced#Owner DID creation]]
#[test]
fn prerotation_owner_creation_commits_to_next_keys() {
    let update = composite(1);
    let assertion = composite(2).public_key();
    let (mut owner, next) = OwnerLog::create(
        &OwnerLogInput {
            location: "owner.example.com",
            version_time: t(T0),
            update_key: &update,
            assertion_key: &assertion,
        },
        &mut rng(7),
    )
    .unwrap();
    let jsonl = owner.to_jsonl();
    let first = &entries(&jsonl)[0];
    let hashes: Vec<String> = first["parameters"]["nextKeyHashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect();
    assert!(!hashes.is_empty());
    assert_eq!(hashes, next.hashes());
    // The pre-rotation key is committed by hash only: the log never holds the key itself, so it
    // lives in the keystore (returned as `NextKeys`) and nowhere else.
    let next_mk = composite_multikey(&next.keys()[0].public_key());
    assert_eq!(key_hash(&next_mk), hashes[0]);
    let text = String::from_utf8(jsonl.clone()).unwrap();
    assert!(!text.contains(&next_mk));
    assert!(!format!("{next:?}").contains(&next_mk));
    assert!(
        verify(&jsonl)
            .unwrap()
            .latest()
            .unwrap()
            .parameters
            .prerotation()
    );

    // Rotating reveals the committed key and commits to a fresh one.
    let next2 = owner.rotate(&next, t(T1), &mut rng(8)).unwrap();
    let log = verify(&owner.to_jsonl()).unwrap();
    let p = &log.latest().unwrap().parameters;
    assert_eq!(p.update_keys, vec![next_mk]);
    assert_eq!(p.next_key_hashes, next2.hashes());

    // The original update key, if stolen now, cannot append an entry.
    let mut w = cz_identity::LogWriter::from_verified(&log).unwrap();
    append_composite(
        &mut w,
        1,
        json!({"updateKeys": [composite_mk(1)], "nextKeyHashes": [composite_hash(9)]}),
        T2,
    );
    assert_eq!(
        verify(&w.to_jsonl()).unwrap_err(),
        IdentityError::LogInvalid {
            entry: 3,
            reason: "pre-rotation"
        }
    );
    // A stored owner log loads back and keeps rotating.
    let mut loaded = OwnerLog::from_jsonl(&owner.to_jsonl(), now()).unwrap();
    loaded.rotate(&next2, t(T2), &mut rng(9)).unwrap();
    assert_eq!(loaded.verified().versions().len(), 3);
}
