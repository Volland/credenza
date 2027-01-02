//! Owner-relay sync through the relay host (m3-sync task 5.5): the relay answers pulls and merges
//! change sets for an owner's file, and only the delegated peer and its key are served.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use std::sync::Arc;

use chacha20::ChaCha20Rng;
use common::*;
use cz_crypto::composite::CompositeSigningKey;
use cz_model::Custody;
use cz_model::sync::Origin;
use cz_store::tiramemsu::{Valid, Value};
use cz_store::{
    AssertIn, Cid, ItemKind, ItemWrite, NodeTime, OpenMode, OwnerStore, PartGraph, Retention,
    StoreHost, vocab,
};
use cz_store_native::NativeHost;
use cz_sync::store::{Endpoint, RecordFacts};
use cz_sync::wire::encode_pull;
use rand_core::SeedableRng;

const NOW: NodeTime = NodeTime(1_800_000_000_000);

fn classify(f: &RecordFacts) -> Custody {
    if f.path.as_deref() == Some(r#"["secret"]"#) {
        Custody::Owner
    } else {
        Custody::Node
    }
}

fn no_erasures(_: &[u8]) -> Result<cz_store::VerifiedErasure, String> {
    Err("none".to_owned())
}

/// The owner's device store for `vid`, with a node record and an owner-custody record.
fn device(dir: &std::path::Path, vid: &str) -> (OwnerStore, String) {
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.join("device")));
    let store = OwnerStore::open(host, vid, OpenMode::Create).unwrap();
    let mut node = String::new();
    for (n, path, data) in [
        (1u8, r#"["note"]"#, b"hello relay".as_slice()),
        (2u8, r#"["secret"]"#, b"owner only".as_slice()),
    ] {
        let iri = vocab::record_iri(&Cid::of(&[n]));
        if n == 1 {
            node.clone_from(&iri);
        }
        let s = Value::iri(iri.clone());
        store
            .commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: iri.clone(),
                    data: Some(data),
                    retention: Retention::Forever,
                    received_at: NOW,
                }],
                |tx| {
                    for (p, o) in [
                        ("urn:cz:p:op", "create"),
                        ("urn:cz:p:protocolUri", "urn:example:proto"),
                        ("urn:cz:p:path", path),
                    ] {
                        tx.assert_in(
                            PartGraph::ItemOf(&iri),
                            &s,
                            Value::iri(p),
                            Value::str(o),
                            Valid::ALWAYS,
                        )?;
                    }
                    Ok(())
                },
            )
            .unwrap();
    }
    (store, node)
}

// @tg: verifies:: [[openspec:owner-sync#Revoked node delegation stops sync#Differential revocation gate]] {level: integration}
#[test]
fn the_relay_serves_only_the_delegated_peer_and_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let (dev, node) = device(dir.path(), &h.owner);
    let owner_key = CompositeSigningKey::from_seeds(&[1; 32], &[101; 32]);
    let relay_key = CompositeSigningKey::from_seeds(&[2; 32], &[102; 32]);
    let (owner_pub, relay_pub) = (owner_key.public_key(), relay_key.public_key());
    let open = |_: i64| true;
    let shut = |_: i64| false;
    let classify_fn: &dyn Fn(&RecordFacts) -> Custody = &classify;
    let device_ep = Endpoint {
        role: Origin::Owner,
        peer_vid: NODE,
        peer_key: &relay_pub,
        key: &owner_key,
        gate_open: &open,
        classify: classify_fn,
        erasures: &no_erasures,
    };
    let relay_ep = Endpoint {
        role: Origin::Node,
        peer_vid: &h.owner,
        peer_key: &owner_pub,
        key: &relay_key,
        gate_open: &open,
        classify: classify_fn,
        erasures: &no_erasures,
    };
    let mut rng = ChaCha20Rng::from_seed([4; 32]);
    // the device serves a pull from the relay, and the relay merges the answer
    let reply = device_ep
        .answer_pull(&dev, NODE, &encode_pull(0), NOW, &mut rng)
        .unwrap();
    h.relay
        .sync_accept(&h.owner, &relay_ep, &h.owner, &reply, NOW)
        .unwrap();
    let tenant = h.relay.tenant(&h.owner).unwrap();
    assert_eq!(
        tenant.store().read_data(&node).unwrap().as_deref(),
        Some(&b"hello relay"[..]),
        "the node-custody record and its data reached the relay file"
    );
    assert!(
        tenant
            .store()
            .item(&vocab::record_iri(&Cid::of(&[2])))
            .unwrap()
            .is_none(),
        "the owner-custody record did not"
    );
    drop(tenant);
    // another TSP sender is refused with its rule, and the same bytes from the peer are fine
    let e = h
        .relay
        .sync_accept(
            &h.owner,
            &relay_ep,
            "did:webvh:mallory.example",
            &reply,
            NOW,
        )
        .unwrap_err();
    assert_eq!(e.rule(), Some("sync/unknown-peer"));
    // a closed delegation answers nothing from the file
    let closed = Endpoint {
        gate_open: &shut,
        ..Endpoint {
            role: Origin::Node,
            peer_vid: &h.owner,
            peer_key: &owner_pub,
            key: &relay_key,
            gate_open: &open,
            classify: classify_fn,
            erasures: &no_erasures,
        }
    };
    let e = h
        .relay
        .sync_answer_pull(&h.owner, &closed, &h.owner, &encode_pull(0), NOW, &mut rng)
        .unwrap_err();
    assert_eq!(e.rule(), Some("sync/delegation-revoked"));
    // the relay answers the device's pull with receipts and node records only
    let back = h
        .relay
        .sync_answer_pull(
            &h.owner,
            &relay_ep,
            &h.owner,
            &encode_pull(0),
            NOW,
            &mut rng,
        )
        .unwrap();
    device_ep.accept(&dev, NODE, &back, NOW).unwrap();
    // an unknown owner is not served
    assert!(
        h.relay
            .sync_accept("did:webvh:nobody.example", &relay_ep, &h.owner, &reply, NOW)
            .is_err()
    );
}

// @tg: verifies:: [[openspec:owner-sync#Revoked node delegation stops sync#Relay pushes after revocation]] {level: integration}
#[test]
fn the_sync_gate_follows_the_node_delegation_and_closes_on_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let t0 = common::NOW;
    assert!(h.relay.sync_gate_open(&h.owner, NodeTime(t0 + 10)).unwrap());
    let id = {
        let tenant = h.relay.tenant(&h.owner).unwrap();
        cz_ingest::stored_grants(tenant.store()).unwrap()[0]
            .id
            .clone()
    };
    let rev = cz_grants::RevocationDoc::of(&id).to_bytes();
    let w = write(
        &h.key,
        &h.owner,
        (cz_grants::GRANTS_PROTOCOL, cz_protocol::GRANTS_HASH),
        cz_grants::protocol::PATH_REVOCATION,
        &rev,
        cz_grants::GRANTS_MEDIA_TYPE,
    );
    h.relay
        .receive(&h.owner, from(&h.owner, w), NodeTime(t0 + 500))
        .unwrap();
    assert!(
        h.relay
            .sync_gate_open(&h.owner, NodeTime(t0 + 400))
            .unwrap(),
        "before the revocation the gate was open"
    );
    assert!(
        !h.relay
            .sync_gate_open(&h.owner, NodeTime(t0 + 501))
            .unwrap(),
        "from the revocation on it is closed"
    );
}
