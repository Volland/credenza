//! One core instance per owner file (m2-relay-relationships task 5.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use credenza_relay::system::Registration;
use credenza_relay::tenants::NodeClock;
use credenza_relay::{Relay, RelayError};
use cz_model::relationship::{Actor, Event};
use cz_relationship::machine::{new_book, step};
use cz_store::{OwnerStore, StoreName};

const ALICE: &str = "did:webvh:relay.example:alice";
const BOB: &str = "did:webvh:relay.example:bob";
const CAROL: &str = "did:web:carol.example";

const NODE: &str = "did:webvh:relay.example:node";

struct Fixed(i64);
impl NodeClock for Fixed {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

fn reg(owner: &str, at: i64) -> Registration {
    Registration {
        owner_vid: owner.into(),
        grant_id: format!("zQm-grant-{at}"),
        onboarded_at: at,
        offboarded_at: None,
    }
}

/// A relationship receipt for `peer`, written through ingest at node time `t`.
fn write_receipt(store: &OwnerStore, owner: &str, peer: &str, t: i64) {
    let b = new_book(owner, cz_model::relationship::Mode::Auto, false, 1000);
    let e = Event::Request { peer: peer.into() };
    let (after, r) = step(&b, Actor::Owner, u64::try_from(t).unwrap(), &e);
    cz_relationship::store::record(store, Actor::Owner, &e, &b, &after, &r).unwrap();
}

fn dump(store: &OwnerStore) -> String {
    let view = store.db().now();
    let mut out = String::new();
    for t in view.triples(None, None, None).unwrap() {
        out.push_str(&format!(
            "{:?} {:?} {:?}\n",
            view.decode(t.s).unwrap(),
            view.decode(t.p).unwrap(),
            view.decode(t.o).unwrap()
        ));
    }
    out
}

// @tg: verifies:: [[openspec:relay-host#One core instance per owner file#Two owners, two files]]
#[test]
fn instances_two_owners_two_files() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    let alice = relay.host_owner(&reg(ALICE, 10)).unwrap();
    let bob = relay.host_owner(&reg(BOB, 11)).unwrap();
    alice.write(&Fixed(100), |s, t| write_receipt(s, ALICE, CAROL, t.0));
    bob.write(&Fixed(100), |s, t| write_receipt(s, BOB, CAROL, t.0));

    let host = relay.tenants().host();
    let (na, nb) = (StoreName::for_vid(ALICE), StoreName::for_vid(BOB));
    assert_ne!(host.graph_path(&na), host.graph_path(&nb));
    for n in [na, nb] {
        assert!(host.graph_path(&n).exists());
        assert!(host.blob_dir(&n).is_dir());
        let file = host
            .graph_path(&n)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(
            file.contains(&n.as_hex()),
            "{file} is named by the VID hash"
        );
    }
    let (da, db) = (dump(alice.store()), dump(bob.store()));
    assert!(da.contains(CAROL) && db.contains(CAROL));
    assert!(
        !db.contains(ALICE),
        "no statement about Alice in Bob's file"
    );
    assert!(!da.contains(BOB), "no statement about Bob in Alice's file");
    assert_eq!(relay.system().owners().unwrap().len(), 2);
}

// @tg: verifies:: [[openspec:relay-host#One core instance per owner file#Single writer]]
#[test]
fn instances_single_writer_orders_concurrent_messages() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    relay.host_owner(&reg(ALICE, 10)).unwrap();
    let order = Arc::new(Mutex::new(Vec::new()));
    std::thread::scope(|s| {
        for i in 0..8 {
            let order = Arc::clone(&order);
            let relay = &relay;
            s.spawn(move || {
                let t = relay.tenant(ALICE).unwrap();
                // every thread reads the same wall clock: node times still differ
                t.write(&Fixed(1_000), |store, now| {
                    write_receipt(store, ALICE, &format!("did:web:peer{i}.example"), now.0);
                    order.lock().unwrap().push(now.0);
                });
            });
        }
    });
    let order = order.lock().unwrap().clone();
    assert_eq!(order.len(), 8);
    assert!(
        order.windows(2).all(|w| w[0] < w[1]),
        "commit order has increasing node times: {order:?}"
    );
    assert_eq!(order[0], 1_000);
}

#[test]
fn instances_route_and_unknown_owner() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    relay.host_owner(&reg(ALICE, 10)).unwrap();
    relay
        .system()
        .add_route("did:web:alice-agent.example", ALICE)
        .unwrap();
    let t = relay.for_receiver("did:web:alice-agent.example").unwrap();
    assert_eq!(t.owner_vid(), ALICE);
    assert!(matches!(relay.tenant(BOB), Err(RelayError::UnknownOwner)));
    assert!(matches!(
        relay.for_receiver("did:web:nobody.example"),
        Err(RelayError::UnknownOwner)
    ));
    assert!(matches!(
        relay.system().add_route("did:web:x.example", BOB),
        Err(RelayError::UnknownOwner)
    ));
    // reopening finds the registry and the file
    drop(t);
    drop(relay);
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    assert_eq!(
        relay
            .system()
            .route("did:web:alice-agent.example")
            .unwrap()
            .as_deref(),
        Some(ALICE)
    );
    assert_eq!(relay.tenant(ALICE).unwrap().owner_vid(), ALICE);
}
