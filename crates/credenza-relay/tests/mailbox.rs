//! The mailbox on the relay (m2-mailbox task 5.10): owner-custody entries are opaque, the
//! `unfetchedTtl` setting is bounded, open files are ticked (and a file is ticked when it opens),
//! and a subscription holds a `Tenant::subscribe` lease for its stream's life.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use std::sync::Arc;

use common::*;
use credenza::signed_revocation_write;
use credenza_relay::RelayError;
use credenza_relay::mailbox::DEFAULT_UNFETCHED_TTL_MS;
use credenza_relay::quota::{Arrival, DAY_MS};
use credenza_relay::router::Held;
use credenza_relay::tenants::FixedNow;
use cz_ingest::IngestOutcome;
use cz_model::mailbox::{AckTarget, Entry, Op, PullFilter, Reply};
use cz_model::{Grant, Time};
use cz_store::{NodeTime, StoreError};

fn t(n: i64) -> Time {
    u64::try_from(n).unwrap()
}

/// Holds an opaque message for the owner at node time `at`; returns its receipt (the entry hash).
fn hold(h: &Hosted, inner: &[u8], at: i64) -> String {
    let envelope = [b"outer:".as_slice(), inner].concat();
    let out = h
        .relay
        .hold_for_owner(
            &Arrival {
                receiver: &h.owner,
                sender: &h.sender,
                envelope: &envelope,
                at: NodeTime(at),
            },
            inner,
        )
        .unwrap();
    let Held::ReceiptOnly { receipt } = out else {
        panic!("{out:?}")
    };
    receipt
}

/// The node delegation the owner onboarded with.
fn delegation(h: &Hosted) -> Grant {
    let tenant = h.relay.tenant(&h.owner).unwrap();
    let id = cz_ingest::stored_grants(tenant.store()).unwrap()[0]
        .id
        .clone();
    drop(tenant);
    h.relay.mailbox_grant(&h.owner, &id).unwrap().unwrap()
}

fn pull(h: &Hosted, who: &str, g: Option<&Grant>, at: i64) -> Vec<Entry> {
    let op = Op::Pull {
        who: who.to_string(),
        g: g.cloned(),
        cursor: 0,
        f: PullFilter::default(),
        limit: 100,
        at: t(at),
    };
    match h.relay.mailbox_apply(&h.owner, &op, NodeTime(at)).unwrap() {
        Reply::Entries { es } => es,
        other => panic!("{other:?}"),
    }
}

/// `unfetchedTtl` is a relay setting: 30 days by default, 1 to 365 days, refused outside (D11).
#[test]
fn mailbox_unfetched_ttl_setting_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let sys = h.relay.system();
    assert_eq!(sys.unfetched_ttl().unwrap(), DEFAULT_UNFETCHED_TTL_MS);
    assert_eq!(DEFAULT_UNFETCHED_TTL_MS, 30 * DAY_MS);
    sys.set_unfetched_ttl(7 * DAY_MS).unwrap();
    assert_eq!(sys.unfetched_ttl().unwrap(), 7 * DAY_MS);
    for bad in [0, -DAY_MS, 366 * DAY_MS, DAY_MS + 1] {
        assert!(
            matches!(
                sys.set_unfetched_ttl(bad),
                Err(RelayError::InvalidSetting(_))
            ),
            "{bad} refused"
        );
    }
    assert_eq!(
        sys.unfetched_ttl().unwrap(),
        7 * DAY_MS,
        "unchanged by a refusal"
    );
    sys.set_unfetched_ttl(DAY_MS).unwrap();
    sys.set_unfetched_ttl(365 * DAY_MS).unwrap();
    assert_eq!(
        h.relay.mailbox_settings().unwrap().unfetched_ttl,
        t(365 * DAY_MS)
    );
}

// @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Agent pulls on the relay]]
#[test]
fn mailbox_owner_custody_is_opaque_on_the_relay() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let held = hold(&h, b"sealed to the owner", NOW + 1_000);
    let out = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"n":1}"#),
            NodeTime(NOW + 1_001),
        )
        .unwrap();
    let IngestOutcome::Admitted { record, .. } = out else {
        panic!("{out:?}")
    };
    let owner_view = pull(&h, &h.owner.clone(), None, NOW + 2_000);
    let e = owner_view
        .iter()
        .find(|e| e.hash == held)
        .expect("owner sees the held entry");
    assert!(e.is_opaque && e.blob);
    assert!(
        owner_view
            .iter()
            .any(|e| e.hash == record.to_string() && !e.is_opaque)
    );
    // the node, under its delegation over P (read), sees the node-custody entry, never the opaque one
    let d = delegation(&h);
    let node_view = pull(&h, NODE, Some(&d), NOW + 2_001);
    assert!(node_view.iter().any(|e| e.hash == record.to_string()));
    assert!(
        node_view.iter().all(|e| e.hash != held),
        "opaque entries stay with the owner"
    );
}

// @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Owner never fetches]]
// @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Fetched in time]]
#[test]
fn mailbox_ticks_open_files_and_files_as_they_open() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    h.relay.system().set_unfetched_ttl(DAY_MS).unwrap();
    let t0 = NOW + 1_000;
    let a = hold(&h, b"first", t0);
    let b = hold(&h, b"second", t0 + 1);
    let kept = hold(&h, b"fetched", t0 + 2);
    let owner = h.owner.clone();
    assert_eq!(
        h.relay
            .mailbox_apply(
                &owner,
                &Op::Ack {
                    who: owner.clone(),
                    g: None,
                    target: AckTarget::One { h: kept.clone() },
                    at: 0
                },
                NodeTime(t0 + 10)
            )
            .unwrap(),
        Reply::Acked { n: 1 }
    );
    let data = |r: &str| h.relay.tenant(&owner).unwrap().store().read_data(r);
    // before unfetchedTtl nothing is deleted
    h.relay.tick_open(NodeTime(t0 + DAY_MS - 1)).unwrap();
    assert!(data(&a).unwrap().is_some());
    // a tick of the open files at unfetchedTtl deletes the first payload
    h.relay.tick_open(NodeTime(t0 + DAY_MS)).unwrap();
    assert!(matches!(data(&a), Err(StoreError::ContentErased)));
    // the file closes; it opens after the second payload's time and is ticked as it opens
    h.relay.tenants().close(&owner).unwrap();
    assert!(!h.relay.tenants().is_open(&owner));
    h.relay
        .tenants()
        .set_clock(Arc::new(FixedNow(t0 + 1 + DAY_MS)));
    assert!(
        matches!(data(&b), Err(StoreError::ContentErased)),
        "ticked on open"
    );
    // the acked payload was released at its ack; entries and receipts stay
    let es = pull(&h, &owner, None, t0 + 2 * DAY_MS);
    for r in [&a, &b, &kept] {
        let e = es.iter().find(|e| &e.hash == r).unwrap();
        assert!(!e.blob, "{r}: payload gone, entry kept");
    }
}

// @tg: verifies:: [[openspec:mailbox#Subscriptions end when their grant is revoked#Revocation during a subscription]]
#[test]
fn mailbox_subscribe_holds_a_lease_until_the_stream_ends() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let out = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"n":1}"#),
            NodeTime(NOW + 1_000),
        )
        .unwrap();
    let IngestOutcome::Admitted { record, .. } = out else {
        panic!("{out:?}")
    };
    let d = delegation(&h);
    let owner = h.owner.clone();
    let step = h
        .relay
        .mailbox_subscribe(
            &owner,
            NODE,
            Some(&d),
            0,
            &PullFilter::default(),
            60_000,
            NodeTime(NOW + 2_000),
        )
        .unwrap();
    assert!(
        step.delivery
            .entries
            .iter()
            .any(|e| e.hash == record.to_string())
    );
    assert_eq!(step.delivery.ended, None);
    let expires = step.lease_expires.expect("the stream holds a lease");
    let tenant = h.relay.tenant(&owner).unwrap();
    assert!(
        tenant
            .subscriptions(NOW + 2_001)
            .unwrap()
            .iter()
            .any(|(who, e)| who == NODE && *e == expires)
    );
    assert!(
        tenant.subscribed_at(NOW + 2_001),
        "the file is busy while the stream lives"
    );
    drop(tenant);
    // the owner revokes the delegation: the next step ends the stream and releases the lease
    let revocation = signed_revocation_write(&owner, &h.key, &d.id, NOW + 3_000).unwrap();
    let out = h
        .relay
        .receive(&owner, from(&owner, revocation), NodeTime(NOW + 3_000))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    let step = h
        .relay
        .mailbox_subscribe(
            &owner,
            NODE,
            Some(&d),
            0,
            &PullFilter::default(),
            60_000,
            NodeTime(NOW + 4_000),
        )
        .unwrap();
    assert_eq!(step.delivery.ended, Some("grant-revoked"));
    assert_eq!(step.lease_expires, None);
    let tenant = h.relay.tenant(&owner).unwrap();
    assert!(
        tenant.subscriptions(NOW + 4_001).unwrap().is_empty(),
        "lease released"
    );
    // the owner's own subscription never ends by revocation; unsubscribe releases it
    let step = h
        .relay
        .mailbox_subscribe(
            &owner,
            &owner,
            None,
            0,
            &PullFilter::default(),
            60_000,
            NodeTime(NOW + 5_000),
        )
        .unwrap();
    assert!(step.lease_expires.is_some());
    assert!(
        h.relay
            .mailbox_unsubscribe(&owner, &owner, NodeTime(NOW + 5_001))
            .unwrap()
    );
}

/// The owner's device pulls an opaque entry from the relay, reads it, and acks it there: the relay
/// deletes the payload and keeps the receipt and entry.
// @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Owner fetches and acks]]
#[test]
fn mailbox_owner_fetches_and_acks_an_opaque_entry() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let inner = b"for the owner's core";
    let held = hold(&h, inner, NOW + 1_000);
    let owner = h.owner.clone();
    let es = pull(&h, &owner, None, NOW + 2_000);
    let e = es.iter().find(|e| e.hash == held).unwrap();
    assert!(e.is_opaque && e.blob);
    let tenant = h.relay.tenant(&owner).unwrap();
    assert_eq!(
        tenant.store().read_data(&held).unwrap().as_deref(),
        Some(inner.as_slice())
    );
    drop(tenant);
    let ack = Op::Ack {
        who: owner.clone(),
        g: None,
        target: AckTarget::One { h: held.clone() },
        at: 0,
    };
    assert_eq!(
        h.relay
            .mailbox_apply(&owner, &ack, NodeTime(NOW + 3_000))
            .unwrap(),
        Reply::Acked { n: 1 }
    );
    let tenant = h.relay.tenant(&owner).unwrap();
    assert!(matches!(
        tenant.store().read_data(&held),
        Err(StoreError::ContentErased)
    ));
    drop(tenant);
    let e = pull(&h, &owner, None, NOW + 4_000)
        .into_iter()
        .find(|e| e.hash == held)
        .unwrap();
    assert!(e.acked && !e.blob, "receipt and entry kept");
}

/// TSP payload operations on the relay (task 5.11): the reply payload answers as the operation
/// does, a `subscribe` holds the sender's lease, and a grant of another VID or a malformed payload
/// answers an error.
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads#Grant of another grantee]]
#[test]
fn mailbox_payload_answers_tsp_operations_on_the_relay() {
    use cz_mailbox::wire::{self, Filter, WireOp};
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let out = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"n":1}"#),
            NodeTime(NOW + 1_000),
        )
        .unwrap();
    let IngestOutcome::Admitted { record, .. } = out else {
        panic!("{out:?}")
    };
    let d = delegation(&h);
    let owner = h.owner.clone();
    let ask = |sender: &str, op: &WireOp, grant: Option<&str>, at: i64| {
        let reply = h
            .relay
            .mailbox_payload(&owner, sender, &wire::encode_op(op, grant), NodeTime(at))
            .unwrap();
        wire::decode_reply(&reply).unwrap()
    };
    let pull = WireOp::Pull {
        cursor: 0,
        filter: Filter::default(),
        limit: 50,
    };
    let r = ask(NODE, &pull, Some(&d.id), NOW + 2_000);
    assert_eq!(r["t"], "entries");
    assert!(
        r["es"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["hash"] == record.to_string())
    );
    // a subscribe holds the sender's lease
    let sub = WireOp::Subscribe {
        cursor: 0,
        filter: Filter::default(),
    };
    let r = ask(NODE, &sub, Some(&d.id), NOW + 3_000);
    assert_eq!(
        (r["t"].as_str(), r["ended"].is_null()),
        (Some("delivery"), true)
    );
    let tenant = h.relay.tenant(&owner).unwrap();
    assert!(
        tenant
            .subscriptions(NOW + 3_001)
            .unwrap()
            .iter()
            .any(|(who, _)| who == NODE)
    );
    drop(tenant);
    // another VID cannot use the node's grant; a malformed payload changes nothing
    let r = ask("did:example:mallory", &pull, Some(&d.id), NOW + 4_000);
    assert_eq!(r, serde_json::json!({"t": "error", "rule": "no-authority"}));
    let bad = h
        .relay
        .mailbox_payload(
            &owner,
            NODE,
            br#"{"op":{"h":"x","t":"release"},"type":"credenza/mailbox/v1","x":1}"#,
            NodeTime(NOW + 5_000),
        )
        .unwrap();
    assert_eq!(
        wire::decode_reply(&bad).unwrap(),
        serde_json::json!({"t": "error", "rule": "payload-malformed"})
    );
}
