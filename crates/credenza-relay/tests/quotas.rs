//! Quotas at the envelope stage (task 5.7) and refused messages counting (task 5.8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{NOW, hosted};
use credenza_relay::quota::{
    Arrival, DAY_MS, EnvelopeOutcome, MINUTE_MS, QUOTA_BYTES, QUOTA_MESSAGES, QuotaSettings,
    RATE_LIMIT,
};
use cz_ingest::IngestOutcome;
use cz_store::NodeTime;

fn arrival<'a>(h: &'a common::Hosted, sender: &'a str, env: &'a [u8], at: i64) -> Arrival<'a> {
    Arrival {
        receiver: &h.owner,
        sender,
        envelope: env,
        at: NodeTime(at),
    }
}

fn refused(o: &EnvelopeOutcome) -> Option<&str> {
    match o {
        EnvelopeOutcome::Refused { rule, .. } => Some(rule),
        EnvelopeOutcome::UnknownOwner => Some(credenza_relay::isolation::UNKNOWN_OWNER),
        EnvelopeOutcome::Passed => None,
    }
}

// @tg: verifies:: [[openspec:relay-host#Quotas are enforced at the envelope stage#Storage quota full]]
#[test]
fn quotas_storage_full_refuses_and_records_a_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let r = &h.relay;
    // the quota leaves 100 KiB of room ("99.9 of 100 MiB used")
    let used = r.stored_bytes(&h.owner);
    r.system()
        .set_quota(
            &h.owner,
            &QuotaSettings {
                bytes: used + 100 * 1024,
                ..QuotaSettings::default()
            },
        )
        .unwrap();
    let env = vec![7u8; 200 * 1024];
    let out = r
        .envelope(&arrival(&h, "did:web:big.example", &env, NOW + 1_000))
        .unwrap();
    let EnvelopeOutcome::Refused { rule, receipt } = &out else {
        panic!("{out:?}")
    };
    assert_eq!(rule, QUOTA_BYTES);
    // the receipt records sender, size and node time
    let t = r.tenant(&h.owner).unwrap();
    let view = t.store().db().now();
    let s = view
        .encode(&cz_store::tiramemsu::Value::iri(receipt.as_str()))
        .unwrap()
        .unwrap();
    let facts: Vec<String> = view
        .triples(Some(s), None, None)
        .unwrap()
        .into_iter()
        .map(|x| format!("{:?}", view.decode(x.o).unwrap()))
        .collect();
    let all = facts.join(" ");
    assert!(all.contains("did:web:big.example"), "{all}");
    assert!(all.contains(&(200 * 1024).to_string()), "{all}");
    assert!(all.contains("quota-bytes"), "{all}");
    assert!(all.contains(&(NOW + 1_000).to_string()), "{all}");
    // a small message still fits
    let out = r
        .envelope(&arrival(&h, "did:web:big.example", b"x", NOW + 1_001))
        .unwrap();
    assert_eq!(out, EnvelopeOutcome::Passed);
}

// @tg: verifies:: [[openspec:relay-host#Quotas are enforced at the envelope stage#Per-sender rate limit]]
#[test]
fn quotas_per_sender_rate_limit() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let r = &h.relay;
    let t0 = NOW + 10_000;
    for i in 0..60 {
        let out = r
            .envelope(&arrival(&h, "did:web:s1.example", b"m", t0 + i * 900))
            .unwrap();
        assert_eq!(out, EnvelopeOutcome::Passed, "message {i}");
    }
    let out = r
        .envelope(&arrival(&h, "did:web:s1.example", b"m", t0 + 59_000))
        .unwrap();
    assert_eq!(refused(&out), Some(RATE_LIMIT), "the 61st in one minute");
    let out = r
        .envelope(&arrival(&h, "did:web:s2.example", b"m", t0 + 59_000))
        .unwrap();
    assert_eq!(out, EnvelopeOutcome::Passed, "other senders are unaffected");
    // the window is (at - 1 min, at]: the first arrival leaves it exactly a minute later
    let out = r
        .envelope(&arrival(&h, "did:web:s1.example", b"m", t0 + MINUTE_MS - 1))
        .unwrap();
    assert_eq!(refused(&out), Some(RATE_LIMIT));
    let out = r
        .envelope(&arrival(&h, "did:web:s1.example", b"m", t0 + MINUTE_MS))
        .unwrap();
    assert_eq!(out, EnvelopeOutcome::Passed);
}

// @tg: verifies:: [[openspec:relay-host#Quotas are enforced at the envelope stage#Owner is not rate limited]]
#[test]
fn quotas_owner_is_not_rate_limited_but_counts_toward_storage() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let r = &h.relay;
    let t0 = NOW + 10_000;
    for i in 0..10_000 {
        let out = r
            .envelope(&arrival(&h, &h.owner, b"change-set", t0 + i * 5))
            .unwrap();
        assert_eq!(out, EnvelopeOutcome::Passed, "owner message {i}");
    }
    assert_eq!(
        r.system().messages_in_day(&h.owner, t0 + 50_000).unwrap(),
        10_000
    );
    // the owner's bytes count toward the storage quota: past it, the owner is refused too
    let used = r.stored_bytes(&h.owner);
    r.system()
        .set_quota(
            &h.owner,
            &QuotaSettings {
                bytes: used,
                ..QuotaSettings::default()
            },
        )
        .unwrap();
    let out = r
        .envelope(&arrival(&h, &h.owner, b"one more", t0 + 60_000))
        .unwrap();
    assert_eq!(refused(&out), Some(QUOTA_BYTES));
}

#[test]
fn quotas_messages_per_rolling_day() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let r = &h.relay;
    r.system()
        .set_quota(
            &h.owner,
            &QuotaSettings {
                messages_per_day: 3,
                ..QuotaSettings::default()
            },
        )
        .unwrap();
    let t0 = NOW + 10_000;
    for i in 0..3 {
        let out = r
            .envelope(&arrival(&h, "did:web:s1.example", b"m", t0 + i))
            .unwrap();
        assert_eq!(out, EnvelopeOutcome::Passed);
    }
    let out = r
        .envelope(&arrival(&h, "did:web:s2.example", b"m", t0 + 3 * MINUTE_MS))
        .unwrap();
    assert_eq!(refused(&out), Some(QUOTA_MESSAGES));
    // a day later the first minute has rolled out
    let out = r
        .envelope(&arrival(&h, "did:web:s2.example", b"m", t0 + DAY_MS))
        .unwrap();
    assert_eq!(out, EnvelopeOutcome::Passed);
}

// @tg: verifies:: [[openspec:relay-host#Refused messages count toward the message quota#Refused after decryption still counts]]
#[test]
fn quota_counts_refused_after_decryption() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let r = &h.relay;
    let at = NOW + 10_000;
    let before = r.system().messages_in_day(&h.owner, at).unwrap();
    let msg = h.sender_message("closed", r#"{"x":1}"#);
    let out = r
        .envelope(&arrival(&h, &h.sender, &msg.payload, at))
        .unwrap();
    assert_eq!(out, EnvelopeOutcome::Passed);
    // decrypted and refused at admission: the owner transaction commits only a refusal receipt
    let out = r.receive(&h.owner, msg, NodeTime(at)).unwrap();
    let IngestOutcome::Refused { rule, .. } = &out else {
        panic!("{out:?}")
    };
    assert_eq!(rule, "no-authority");
    assert_eq!(
        r.system().messages_in_day(&h.owner, at).unwrap(),
        before + 1
    );
}
