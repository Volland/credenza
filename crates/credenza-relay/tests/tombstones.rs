//! Tombstones of deleted owners (m2-relay-relationships task 5.16).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Hosted, NODE, NOW, hosted};
use credenza::signed_revocation_write;
use credenza_relay::keystore::NodeKeystore;
use credenza_relay::offboard::{GRACE_MS, OffboardOutcome, OffboardRequest};
use credenza_relay::quota::{Arrival, EnvelopeOutcome};
use credenza_relay::system::{TOMBSTONE_DELETED_AT, TOMBSTONE_OFFBOARDED_AT};
use credenza_relay::tombstone::{Tombstone, TombstoneKey};
use cz_store::{NodeTime, StoreName};

const ENDPOINT: &str = "https://relay.example/tsp";
const NEVER: &str = "did:webvh:QmNever:never.example.org";

/// Offboards the owner at `at` and returns the node time it took effect.
fn offboard(h: &Hosted, at: i64) -> i64 {
    let grant = h
        .relay
        .system()
        .registration(&h.owner)
        .unwrap()
        .unwrap()
        .grant_id;
    let req = OffboardRequest {
        sender: &h.owner,
        revocation_write: signed_revocation_write(&h.owner, &h.key, &grant, at).unwrap(),
    };
    match h.relay.offboard(&req, NodeTime(at)).unwrap() {
        OffboardOutcome::Offboarded { at, .. } => at,
        other => panic!("{other:?}"),
    }
}

fn reply(h: &Hosted, receiver: &str, at: i64) -> Option<Vec<u8>> {
    let out = h
        .relay
        .envelope(&Arrival {
            receiver,
            sender: &h.sender,
            envelope: b"an envelope",
            at: NodeTime(at),
        })
        .unwrap();
    assert_eq!(out, EnvelopeOutcome::UnknownOwner);
    out.reply()
}

#[test]
fn tombstone_tag_is_hmac_sha256_of_the_vid() {
    // HMAC-SHA-256 with key 0x0b × 32 over the VID's UTF-8 bytes, by an independent implementation
    let key = TombstoneKey::from_bytes([0x0b; 32]);
    assert_eq!(
        key.tag("did:webvh:QmAlice:alice.example.org"),
        "19b17af7f82d3faa3c138854f27bc2bc4f8fe63aac919d034aa2677d97549348"
    );
    assert_ne!(
        key.tag("did:webvh:QmAlice:alice.example.org"),
        key.tag(NEVER)
    );
    assert_ne!(
        key.tag(NEVER),
        TombstoneKey::from_bytes([0x0c; 32]).tag(NEVER)
    );
}

// @tg: verifies:: [[openspec:relay-host#Offboarded owners leave only a tombstone#Tombstone after deletion]]
#[test]
fn tombstone_after_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    let t = offboard(&h, NOW + 1_000);
    // during the grace period there is no tombstone yet
    assert!(h.relay.system().tombstones().unwrap().is_empty());
    h.relay
        .sweep_offboarded(&keys, NodeTime(t + GRACE_MS))
        .unwrap();

    let tag = keys.tombstone_key().tag(&h.owner);
    assert_eq!(
        h.relay.system().tombstones().unwrap(),
        [Tombstone {
            tag: tag.clone(),
            offboarded_at: t,
            deleted_at: t + GRACE_MS,
        }]
    );
    // exactly one tombstone subject, with only the two times, and no VID in clear
    let dump = h.relay.system().dump().unwrap();
    let tombstone_rows: Vec<_> = dump
        .iter()
        .filter(|(s, _, _)| s.contains("urn:cz:relay:tombstone:"))
        .collect();
    assert_eq!(tombstone_rows.len(), 2, "{tombstone_rows:?}");
    // dump rows are Debug forms of the terms, so match the IRIs inside them
    assert!(tombstone_rows.iter().all(|(s, p, _)| s.contains(&tag)
        && (p.contains(TOMBSTONE_OFFBOARDED_AT) || p.contains(TOMBSTONE_DELETED_AT))));
    let text = format!("{dump:?}");
    assert!(!text.contains(&h.owner), "the system file names the owner");
    assert!(!text.contains(&StoreName::for_vid(&h.owner).as_hex()));
    // and no registry or routing entry
    assert!(h.relay.system().registration(&h.owner).unwrap().is_none());
    assert!(h.relay.system().route(&h.owner).unwrap().is_none());
    // sweeping again changes nothing
    h.relay
        .sweep_offboarded(&keys, NodeTime(t + GRACE_MS + 1))
        .unwrap();
    assert_eq!(h.relay.system().tombstones().unwrap().len(), 1);
}

// @tg: verifies:: [[openspec:relay-host#Offboarded owners leave only a tombstone#Operator checks a departure]]
#[test]
fn tombstone_operator_checks_a_departure() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    let never_reply = reply(&h, NEVER, NOW + 500);
    let t = offboard(&h, NOW + 1_000);
    assert_eq!(
        h.relay.departure(&keys, &h.owner).unwrap(),
        None,
        "not yet deleted"
    );
    h.relay
        .sweep_offboarded(&keys, NodeTime(t + GRACE_MS))
        .unwrap();

    let gone = h.relay.departure(&keys, &h.owner).unwrap().unwrap();
    assert_eq!((gone.offboarded_at, gone.deleted_at), (t, t + GRACE_MS));
    assert_eq!(h.relay.departure(&keys, NEVER).unwrap(), None);
    // another node's keystore is refused; another tombstone key finds nothing
    let other = NodeKeystore::generate("did:webvh:QmOther:other.example.org", ENDPOINT).unwrap();
    assert!(h.relay.departure(&other, &h.owner).is_err());
    let rekeyed = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    assert_eq!(h.relay.departure(&rekeyed, &h.owner).unwrap(), None);
    // a message for the departed VID is refused exactly as for a never-hosted VID
    assert_eq!(reply(&h, &h.owner, t + GRACE_MS + 1), never_reply);
    assert_eq!(reply(&h, NEVER, t + GRACE_MS + 1), never_reply);
}

/// No routing, refusal or quota decision reads tombstones: the modules that make them do not
/// name them.
#[test]
fn tombstone_read_by_no_routing_refusal_or_quota_path() {
    let decision_paths = [
        ("router.rs", include_str!("../src/router.rs")),
        ("quota.rs", include_str!("../src/quota.rs")),
        ("isolation.rs", include_str!("../src/isolation.rs")),
        ("serve.rs", include_str!("../src/serve.rs")),
        ("onboard.rs", include_str!("../src/onboard.rs")),
        ("tenants.rs", include_str!("../src/tenants.rs")),
    ];
    for (name, src) in decision_paths {
        assert!(
            !src.to_lowercase().contains("tombstone"),
            "{name} names tombstones"
        );
    }
    // in the system file, only the tombstone functions and the deletion read or write them
    let system = include_str!("../src/system.rs");
    for f in [
        "fn registration",
        "fn route(",
        "fn owners",
        "fn quota",
        "fn messages_in_day",
    ] {
        let body = system.split(f).nth(1).expect(f);
        let body = body.split("\n    pub fn ").next().unwrap_or(body);
        assert!(!body.contains("TOMBSTONE"), "{f} reads tombstones");
    }
}
