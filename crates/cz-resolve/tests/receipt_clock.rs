//! The receipt clock over resolution (identity-resolution "Messages verify against the key valid
//! at receipt", design D3): the author's method is the one valid at the node time of receipt in
//! the resolved versions, whatever the message claims.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{IdentityError, Role};
use cz_model::Stage;
use cz_resolve::{AUTHOR_SIGNATURE, Resolver, ResolverConfig, verify_author_at_receipt};

const D01: &str = "2027-01-01T00:00:00Z";
const D10: &str = "2027-01-10T00:00:00Z";
const D15: &str = "2027-01-15T00:00:00Z";
const D20: &str = "2027-01-20T00:00:00Z";
const D30: &str = "2027-01-30T00:00:00Z";
const LOG: &str = "https://example.com/alice/did.jsonl";

/// The author's log before (K1 = key 11) and after (K2 = key 12 from valid time 20) rotation.
fn setup() -> (MockFetch, String, Vec<u8>) {
    let before = webvh_log("example.com:alice", &[(D01, 11)]);
    let after = webvh_log("example.com:alice", &[(D01, 11), (D20, 12)]);
    assert_eq!(did_of(&before), did_of(&after));
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Body(before.to_jsonl()));
    (fetch, did_of(&before), after.to_jsonl())
}

// @tg: verifies:: [[openspec:identity-resolution#Messages verify against the key valid at receipt#Earlier signature survives rotation]]
#[test]
fn receipt_clock_earlier_signature_survives_rotation() {
    let (fetch, did, after) = setup();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let m = message(1, D10);
    let sig = sign(11, &m);
    let author = r.resolve(&did, Role::Owner, ms(D10)).unwrap();
    let vm = format!("{did}#key-11");
    let first = verify_author_at_receipt(&author, &vm, ms(D10), |k| verifies(k, &m, &sig)).unwrap();
    assert_eq!(first.verified_at, t(D10));
    // The rotation is resolved later; the result stored at 10 is a value and stays as it was.
    fetch.set(LOG, Serve::Body(after));
    let later = r.resolve(&did, Role::Owner, ms(D30)).unwrap();
    assert_eq!(later.new_versions, 1);
    // Re-checking at the original receipt time over the new history gives the same result.
    let again = verify_author_at_receipt(&later, &vm, ms(D10), |k| verifies(k, &m, &sig)).unwrap();
    assert_eq!(again, first);
}

// @tg: verifies:: [[openspec:identity-resolution#Messages verify against the key valid at receipt#Later signature with the old key]]
#[test]
fn receipt_clock_later_signature_with_the_old_key_fails() {
    let (fetch, did, after) = setup();
    fetch.set(LOG, Serve::Body(after));
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let author = r.resolve(&did, Role::Owner, ms(D30)).unwrap();
    let m = message(2, D30);
    let sig = sign(11, &m);
    let refusal = verify_author_at_receipt(&author, &format!("{did}#key-11"), ms(D30), |k| {
        verifies(k, &m, &sig)
    })
    .unwrap_err();
    assert_eq!(refusal.stage, Stage::Admission);
    assert_eq!(refusal.rule, AUTHOR_SIGNATURE);
    assert_eq!(refusal.cause, Some(IdentityError::KeyNotValidAtTime));
    // K2 is the key at 30.
    let sig2 = sign(12, &m);
    verify_author_at_receipt(&author, &format!("{did}#key-12"), ms(D30), |k| {
        verifies(k, &m, &sig2)
    })
    .unwrap();
}

// @tg: verifies:: [[openspec:identity-resolution#Messages verify against the key valid at receipt#Backdated message]]
#[test]
fn receipt_clock_backdated_claim_is_ignored() {
    let (fetch, did, after) = setup();
    fetch.set(LOG, Serve::Body(after));
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let author = r.resolve(&did, Role::Owner, ms(D30)).unwrap();
    // The message claims dateCreated 15, when K1 was valid; only the node time of receipt counts.
    let m = message(3, D15);
    let sig = sign(11, &m);
    let refusal = verify_author_at_receipt(&author, &format!("{did}#key-11"), ms(D30), |k| {
        verifies(k, &m, &sig)
    })
    .unwrap_err();
    assert_eq!(refusal.cause, Some(IdentityError::KeyNotValidAtTime));
}
