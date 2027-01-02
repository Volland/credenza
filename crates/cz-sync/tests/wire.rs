//! Task 5.5: the sync payloads are strict and canonical, carry no actor and no signature flag,
//! and a pull is answered only while the delegation gate is open and only for the peer.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::sync::Side;
use cz_sync::wire::{
    CHANGESET_TYPE, PAYLOAD_MALFORMED, PULL_TYPE, PayloadKind, WireRefusal, check_sender,
    decode_change_set, decode_pull, encode_change_set, encode_pull, handle_pull, kind_of,
};
use cz_sync::{SyncRefusal, revoke_delegation};

fn side() -> Side {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/sync/sync.jsonl"
    );
    let c = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|c| c["kind"] == "sync-import" && c["expect"]["import"]["t"] == "ok")
        .unwrap();
    serde_json::from_value(c["side"].clone()).unwrap()
}

#[test]
fn wire_change_set_round_trips_in_canonical_form() {
    let p = encode_change_set(10, 40, "bundle-bytes");
    assert_eq!(
        p,
        br#"{"bundle":"bundle-bytes","since":10,"type":"credenza/sync/changeset/v1","upto":40}"#
    );
    let w = decode_change_set(&p).unwrap();
    assert_eq!(
        (w.since, w.upto, w.bundle.as_str()),
        (10, 40, "bundle-bytes")
    );
    assert_eq!(kind_of(&p), Some(PayloadKind::ChangeSet));
    assert!(
        !String::from_utf8(p).unwrap().contains("sigOk"),
        "no signature flag on the wire"
    );
}

#[test]
fn wire_pull_round_trips_in_canonical_form() {
    let p = encode_pull(7);
    assert_eq!(
        p,
        br#"{"since":7,"type":"credenza/sync/pull/v1","wantBlobs":[]}"#
    );
    assert_eq!(decode_pull(&p).unwrap().since, 7);
    assert_eq!(kind_of(&p), Some(PayloadKind::Pull));
    assert_eq!(kind_of(br#"{"type":"credenza/mailbox/v1"}"#), None);
}

#[test]
fn wire_decoding_is_strict() {
    let cs = |s: &str| decode_change_set(s.as_bytes());
    assert!(
        cs(r#"{"bundle":"b","since":1,"type":"credenza/sync/changeset/v1","upto":2}"#).is_some()
    );
    // Not canonical: whitespace, key order.
    assert!(
        cs(r#"{ "bundle":"b","since":1,"type":"credenza/sync/changeset/v1","upto":2}"#).is_none()
    );
    assert!(
        cs(r#"{"since":1,"bundle":"b","type":"credenza/sync/changeset/v1","upto":2}"#).is_none()
    );
    // Unknown key, missing key, null, wrong type, a pull read as a change set.
    assert!(
        cs(r#"{"actor":"x","bundle":"b","since":1,"type":"credenza/sync/changeset/v1","upto":2}"#)
            .is_none()
    );
    assert!(cs(r#"{"bundle":"b","since":1,"type":"credenza/sync/changeset/v1"}"#).is_none());
    assert!(
        cs(r#"{"bundle":null,"since":1,"type":"credenza/sync/changeset/v1","upto":2}"#).is_none()
    );
    assert!(cs(r#"{"bundle":"b","since":1,"type":"credenza/sync/pull/v1","upto":2}"#).is_none());
    assert!(decode_pull(&encode_change_set(1, 2, "b")).is_none());
    assert!(decode_pull(br#"{"since":1,"type":"credenza/sync/pull/v1","sigOk":true}"#).is_none());
    assert_eq!(
        (CHANGESET_TYPE, PULL_TYPE),
        ("credenza/sync/changeset/v1", "credenza/sync/pull/v1")
    );
}

#[test]
fn wire_only_the_peer_may_pull() {
    let sd = side();
    let t = 200;
    assert_eq!(handle_pull(&sd, &sd.peer, &encode_pull(5), t), Ok(5));
    for other in [sd.me.as_str(), "did:web:second-relay.example"] {
        let e = handle_pull(&sd, other, &encode_pull(5), t).unwrap_err();
        assert_eq!(e, WireRefusal::Sync(SyncRefusal::UnknownPeer));
        assert_eq!(e.rule(), "sync/unknown-peer");
        assert_eq!(check_sender(&sd, other), Err(SyncRefusal::UnknownPeer));
    }
}

#[test]
fn wire_a_revoked_delegation_stops_pulls() {
    let sd = revoke_delegation(&side(), 100);
    let e = handle_pull(&sd, &sd.peer, &encode_pull(5), 200).unwrap_err();
    assert_eq!(e, WireRefusal::Sync(SyncRefusal::DelegationRevoked));
    // The gate is judged at the side's own node time: before the revocation it is still open.
    assert_eq!(handle_pull(&sd, &sd.peer, &encode_pull(5), 50), Ok(5));
    assert_eq!(
        handle_pull(&sd, &sd.peer, b"{}", 200).unwrap_err().rule(),
        PAYLOAD_MALFORMED
    );
}

// @tg: verifies:: [[openspec:owner-sync#Blobs travel with the change set that references them#Blob before merge]] {level: integration}
#[test]
fn wire_blob_and_want_blobs_round_trip_in_canonical_form() {
    use cz_sync::wire::{
        PayloadKind, decode_blob, decode_pull, encode_blob, encode_pull_wanting, kind_of,
    };
    let p = encode_blob("bafkcid", &[0, 1, 254, 255], &[7; 32]);
    assert_eq!(kind_of(&p), Some(PayloadKind::Blob));
    let (cid, ct, key) = decode_blob(&p).unwrap();
    assert_eq!(
        (cid.as_str(), ct, key),
        ("bafkcid", vec![0, 1, 254, 255], vec![7; 32])
    );
    // strict: upper-case hex, odd length and unknown keys are not the wire form
    let upper = String::from_utf8(p.clone())
        .unwrap()
        .replace("feff", "FEFF");
    assert!(decode_blob(upper.as_bytes()).is_none());
    let extra = String::from_utf8(p).unwrap().replacen('{', r#"{"x":1,"#, 1);
    assert!(decode_blob(extra.as_bytes()).is_none());
    let want = encode_pull_wanting(3, &["b".into(), "a".into(), "a".into()]);
    let pull = decode_pull(&want).unwrap();
    assert_eq!(pull.want_blobs, vec!["a".to_string(), "b".to_string()]);
}
