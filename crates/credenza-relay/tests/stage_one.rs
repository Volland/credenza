//! The owner's stage-one policy on the relay (task 5.18): size, quota and rate rules of the
//! compiled policy, evaluated at the envelope stage on the envelope alone, after the operator's
//! quotas.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Hosted, NOW, from, hosted, write};
use credenza_relay::quota::{Arrival, EnvelopeOutcome};
use cz_ingest::IngestOutcome;
use cz_protocol::system::{POLICY_HASH, POLICY_URI};
use cz_store::NodeTime;

const BOB: &str = "did:web:bob.example";

/// Installs the owner policy `body` (rules, limits, block list) at `at`.
fn install(h: &Hosted, body: serde_json::Value, at: i64) {
    let mut doc = serde_json::json!({
        "@context": cz_policy::POLICY_CONTEXT,
        "type": "PolicyDocument",
    });
    for (k, v) in body.as_object().unwrap() {
        doc[k] = v.clone();
    }
    let w = write(
        &h.key,
        &h.owner,
        (POLICY_URI, POLICY_HASH),
        cz_policy::POLICY_PATH,
        &serde_json::to_vec(&doc).unwrap(),
        cz_policy::POLICY_MEDIA_TYPE,
    );
    let out = h
        .relay
        .receive(&h.owner, from(&h.owner, w), NodeTime(at))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
}

fn envelope(h: &Hosted, sender: &str, env: &[u8], at: i64) -> Option<String> {
    let out = h
        .relay
        .envelope(&Arrival {
            receiver: &h.owner,
            sender,
            envelope: env,
            at: NodeTime(at),
        })
        .unwrap();
    match out {
        EnvelopeOutcome::Passed => None,
        EnvelopeOutcome::Refused { rule, .. } => Some(rule),
        EnvelopeOutcome::UnknownOwner => panic!("unknown owner"),
    }
}

fn deny(id: &str, pred: &str) -> serde_json::Value {
    serde_json::json!({"id": id, "stage": "envelope", "deny": {"fact": {"pred": pred, "who": "sender"}}})
}

// @tg: verifies:: [[openspec:policy-records#Size, quota and block list at the envelope#Oversized envelope]]
#[test]
fn stage_one_oversized_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    install(
        &h,
        serde_json::json!({"rules": [deny("too-big", "size-exceeded")], "limits": {"maxEnvelopeBytes": 1_048_576}}),
        NOW,
    );
    // the envelope is opaque bytes: the stage refuses it without opening anything
    assert_eq!(
        envelope(&h, BOB, &vec![0u8; 1_048_577], NOW + 1_000).as_deref(),
        Some("too-big")
    );
    assert_eq!(envelope(&h, BOB, &vec![0u8; 1_048_576], NOW + 2_000), None);
}

// The owner's quota is the owner file and blobs against the owner's limit, apart from the
// operator's quota (which still has room here).
#[test]
fn stage_one_owner_quota() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let limit = h.relay.stored_bytes(&h.owner) + 1024 * 1024;
    install(
        &h,
        serde_json::json!({"rules": [deny("owner-full", "quota-exceeded")], "limits": {"quotaBytes": limit}}),
        NOW,
    );
    let room = usize::try_from(limit - h.relay.stored_bytes(&h.owner)).unwrap();
    assert_eq!(
        envelope(&h, BOB, &vec![0u8; room + 1], NOW + 1_000).as_deref(),
        Some("owner-full")
    );
    assert_eq!(envelope(&h, BOB, &[0u8; 1_000], NOW + 2_000), None);
}

// The rate rule counts the sender's passed messages in (at − w, at] of node time; the owner
// VID is never refused by it.
#[test]
fn stage_one_rate_window_on_the_relay() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    install(
        &h,
        serde_json::json!({"rules": [deny("no-flood", "rate-exceeded")], "limits": {"rate": {"count": 10, "window": 60_000}}}),
        NOW,
    );
    let t0 = NOW + 1_000;
    for i in 0..10 {
        assert_eq!(envelope(&h, BOB, b"m", t0 + i * 100), None, "message {i}");
    }
    assert_eq!(
        envelope(&h, BOB, b"m", t0 + 59_999).as_deref(),
        Some("no-flood")
    );
    assert_eq!(envelope(&h, BOB, b"m", t0 + 60_001), None);
    // another sender has its own window, and the owner is never rate limited
    assert_eq!(
        envelope(&h, "did:web:carol.example", b"m", t0 + 60_002),
        None
    );
    for i in 0..12 {
        assert_eq!(envelope(&h, &h.owner, b"m", t0 + 60_010 + i), None);
    }
}
