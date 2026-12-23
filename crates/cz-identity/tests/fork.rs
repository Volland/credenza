//! Logs only grow (m1-storage-ingest task 4.4, design D15): a re-resolved log must extend the
//! stored one entry by entry.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, check_extends};
use serde_json::json;

const T: [&str; 4] = [
    "2027-01-01T00:00:00Z",
    "2027-03-01T00:00:00Z",
    "2027-06-01T00:00:00Z",
    "2027-09-01T00:00:00Z",
];

/// A standard log of `n` entries; `aka` goes into entry 2's document.
fn log(n: usize, aka: &str) -> Vec<u8> {
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), T[0]);
    for (i, time) in T.iter().enumerate().take(n).skip(1) {
        let mut state = w.last_state().unwrap().clone();
        if i == 1 {
            state["alsoKnownAs"] = json!([aka]);
        }
        let key = ed(1);
        w.append(
            t(time),
            params(json!({})),
            state,
            &cz_identity::Signer::Ed25519(&key),
            &mut rng(1),
            |_| {},
        )
        .unwrap();
    }
    w.to_jsonl()
}

// Partial: the receipt and storage are cz-ingest's.
// @tg: verifies:: [[openspec:identity-resolution#Logs never shrink or fork#Rewritten history]] {level: integration}
#[test]
fn fork_rewritten_history_is_refused() {
    let stored = verify(&log(3, "did:web:example.com")).unwrap();
    // The host serves a log, valid on its own, whose entry 2 differs.
    let rewritten = verify(&log(3, "did:web:attacker.example")).unwrap();
    assert_eq!(rewritten.scid(), stored.scid());
    assert_eq!(
        check_extends(&stored, &rewritten),
        Err(IdentityError::LogForked { entry: 2 })
    );
    // Also when the rewritten log is longer.
    let longer = verify(&log(4, "did:web:attacker.example")).unwrap();
    assert_eq!(
        check_extends(&stored, &longer),
        Err(IdentityError::LogForked { entry: 2 })
    );
    // The stored versions are untouched and still answer key lookups.
    assert_eq!(stored.versions().len(), 3);
    assert!(cz_identity::key_at(&stored, t(T[2])).is_some());
}

#[test]
fn fork_shrunk_log_is_refused() {
    let stored = verify(&log(3, "did:web:example.com")).unwrap();
    let shorter = verify(&log(2, "did:web:example.com")).unwrap();
    assert_eq!(
        check_extends(&stored, &shorter),
        Err(IdentityError::LogForked { entry: 3 })
    );
}

#[test]
fn fork_check_accepts_the_same_or_a_longer_log() {
    let stored = verify(&log(3, "did:web:example.com")).unwrap();
    assert_eq!(check_extends(&stored, &stored), Ok(0));
    let fresh = verify(&log(4, "did:web:example.com")).unwrap();
    assert_eq!(check_extends(&stored, &fresh), Ok(1));
}
