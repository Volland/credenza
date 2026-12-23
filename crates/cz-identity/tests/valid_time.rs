//! Version valid times and `key_at` (identity-resolution "Resolved documents are stored with valid
//! time"; storing the versions under `credenza:dids` is cz-ingest's).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, PublicKey, check_extends, key_at, method_at, version_at};
use serde_json::json;

const JAN: &str = "2027-01-01T00:00:00Z";
const MAR: &str = "2027-03-01T00:00:00Z";
const JUN: &str = "2027-06-01T00:00:00Z";
const SEP: &str = "2027-09-01T00:00:00Z";

/// Entries at Jan 1, Mar 1 and Jun 1 (and Sep 1 with `four`); the document key is key 1, then
/// key 11 from March, then key 12 from June.
fn log(four: bool) -> Vec<u8> {
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), JAN);
    let steps: &[(&str, u8)] = if four {
        &[(MAR, 11), (JUN, 12), (SEP, 12)]
    } else {
        &[(MAR, 11), (JUN, 12)]
    };
    for &(time, doc_key) in steps {
        let did = w.last_state().unwrap()["id"].as_str().unwrap().to_string();
        let key = ed(1);
        w.append(
            t(time),
            params(json!({})),
            doc(&did, &ed_mk(doc_key)),
            &cz_identity::Signer::Ed25519(&key),
            &mut rng(1),
            |_| {},
        )
        .unwrap();
    }
    w.to_jsonl()
}

// Partial: the valid-time intervals of the verified versions; storage is cz-ingest's.
// @tg: verifies:: [[openspec:identity-resolution#Resolved documents are stored with valid time#Three versions]] {level: integration}
#[test]
fn valid_time_three_versions() {
    let log = verify(&log(false)).unwrap();
    let spans: Vec<_> = log
        .versions()
        .iter()
        .map(|v| (v.version_time, v.valid_until))
        .collect();
    assert_eq!(
        spans,
        vec![
            (t(JAN), Some(t(MAR))),
            (t(MAR), Some(t(JUN))),
            (t(JUN), None),
        ]
    );
}

// Partial: the new entries and the closed interval; storage is cz-ingest's.
// @tg: verifies:: [[openspec:identity-resolution#Resolved documents are stored with valid time#Refresh appends]] {level: integration}
#[test]
fn valid_time_refresh_appends_one_version() {
    let stored = verify(&log(false)).unwrap();
    let fresh = verify(&log(true)).unwrap();
    let new = check_extends(&stored, &fresh).unwrap();
    assert_eq!(new, 1);
    let added = &fresh.versions()[stored.versions().len()..];
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].version_time, t(SEP));
    assert_eq!(added[0].valid_until, None);
    // The previous last version is now closed at the new entry's versionTime.
    assert_eq!(stored.versions()[2].valid_until, None);
    assert_eq!(fresh.versions()[2].valid_until, Some(t(SEP)));
}

#[test]
fn valid_time_key_at_before_at_and_after_each_version_time() {
    let log = verify(&log(false)).unwrap();
    let key = |s: &str| match key_at(&log, t(s)) {
        Some(vm) => match vm.key {
            PublicKey::Ed25519(k) => Some(k),
            PublicKey::Composite(_) => None,
        },
        None => None,
    };
    let pk = |seed: u8| Some(ed(seed).verifying_key());
    assert_eq!(key("2026-12-31T23:59:59Z"), None);
    assert_eq!(key(JAN), pk(1));
    assert_eq!(key("2027-02-28T23:59:59Z"), pk(1));
    assert_eq!(key(MAR), pk(11));
    assert_eq!(key("2027-05-31T23:59:59.999Z"), pk(11));
    assert_eq!(key(JUN), pk(12));
    assert_eq!(key("2030-01-01T00:00:00Z"), pk(12));
    assert_eq!(version_at(&log, t(MAR)).unwrap().number, 2);

    // A key the version in force no longer lists is not valid at that time.
    let did = log.did().to_string();
    let id = format!("{did}#key-1");
    assert!(method_at(&log, t(JAN), &id).is_ok());
    assert!(method_at(&log, t(JAN), "#key-1").is_ok());
    assert_eq!(
        method_at(&log, t(JAN), "#key-2").unwrap_err(),
        IdentityError::KeyNotValidAtTime
    );
    assert_eq!(
        method_at(&log, t("2026-01-01T00:00:00Z"), "#key-1").unwrap_err(),
        IdentityError::KeyNotValidAtTime
    );
}

#[test]
fn valid_time_deactivated_did_has_no_key() {
    let mut w = standard(1, json!({"updateKeys": [ed_mk(1)]}), JAN);
    append_ed(
        &mut w,
        1,
        json!({"deactivated": true, "updateKeys": []}),
        MAR,
    );
    let log = verify(&w.to_jsonl()).unwrap();
    assert!(log.deactivated());
    assert!(key_at(&log, t("2027-02-01T00:00:00Z")).is_some());
    assert!(key_at(&log, t(MAR)).is_none());
    assert_eq!(
        method_at(&log, t(JUN), "#key-1").unwrap_err(),
        IdentityError::KeyNotValidAtTime
    );
}
