//! Owner files open on demand, with an LRU of handles (m2-relay-relationships task 5.6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use credenza_relay::Relay;
use credenza_relay::system::Registration;
use credenza_relay::tenants::FixedNow;
use cz_model::relationship::{Actor, Event, Mode};
use cz_relationship::machine::step;
use cz_store::OwnerStore;

const NODE: &str = "did:webvh:relay.example:node";
const A: &str = "did:webvh:relay.example:a";
const B: &str = "did:webvh:relay.example:b";
const C: &str = "did:webvh:relay.example:c";

fn relay(dir: &std::path::Path, owners: &[&str], max: usize) -> Relay {
    let relay = Relay::open(dir, NODE, "https://relay.example/tsp").unwrap();
    for (i, o) in owners.iter().enumerate() {
        relay
            .host_owner(&Registration {
                owner_vid: (*o).into(),
                grant_id: format!("g{i}"),
                onboarded_at: 1,
                offboarded_at: None,
            })
            .unwrap();
    }
    relay.tenants().set_max_open(max);
    relay
}

/// A message for `owner`: one relationship receipt written by its instance at node time `t`.
fn message(relay: &Relay, owner: &str, peer: &str, t: i64) -> i64 {
    let tenant = relay.tenant(owner).unwrap();
    tenant.write(&FixedNow(t), |store, now| {
        let b = cz_relationship::store::load(store, owner, Mode::Auto, false, 1000).unwrap();
        let e = Event::Request { peer: peer.into() };
        let (after, r) = step(&b, Actor::Owner, u64::try_from(now.0).unwrap(), &e);
        cz_relationship::store::record(store, Actor::Owner, &e, &b, &after, &r).unwrap();
        now.0
    })
}

fn snapshot(store: &OwnerStore) -> String {
    let view = store.db().now();
    let mut rows: Vec<String> = view
        .triples(None, None, None)
        .unwrap()
        .into_iter()
        .map(|t| {
            format!(
                "{:?} {:?} {:?}",
                view.decode(t.s).unwrap(),
                view.decode(t.p).unwrap(),
                view.decode(t.o).unwrap()
            )
        })
        .collect();
    rows.sort();
    rows.join("\n")
}

// @tg: verifies:: [[openspec:relay-host#Owner files open on demand#Eviction]]
#[test]
fn open_on_demand_evicts_the_least_recently_used_idle_file() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay(dir.path(), &[A, B, C], 2);
    // hosting opened all three; the cap trims back to two at the next access
    message(&relay, A, "did:web:x.example", 10);
    message(&relay, B, "did:web:x.example", 11);
    assert_eq!(relay.tenants().open_count(), 2);
    assert!(relay.tenants().is_open(A) && relay.tenants().is_open(B));
    // touch B again: A is now the least recently used
    message(&relay, B, "did:web:y.example", 12);
    message(&relay, C, "did:web:x.example", 13);
    assert_eq!(relay.tenants().open_count(), 2);
    assert!(
        !relay.tenants().is_open(A),
        "A was the least recently used idle file"
    );
    assert!(relay.tenants().is_open(B) && relay.tenants().is_open(C));
    let c = relay.tenant(C).unwrap();
    let book = cz_relationship::store::load(c.store(), C, Mode::Auto, false, 1000).unwrap();
    assert_eq!(book.entries.len(), 1, "the message for C was processed");
    assert_eq!(relay.tenants().capacity_warnings(), 0);
}

// @tg: verifies:: [[openspec:relay-host#Owner files open on demand#Busy files are not evicted]]
#[test]
fn open_on_demand_never_evicts_a_busy_file() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay(dir.path(), &[A, B, C], 2);
    message(&relay, A, "did:web:x.example", 10);
    message(&relay, B, "did:web:x.example", 11);
    // live subscriptions hold A's and B's handles
    let sub_a = relay.tenant(A).unwrap();
    let sub_b = relay.tenant(B).unwrap();
    message(&relay, C, "did:web:x.example", 12);
    assert_eq!(relay.tenants().open_count(), 3, "C opened above the cap");
    assert!(relay.tenants().capacity_warnings() >= 1);
    assert!(relay.tenants().is_open(A) && relay.tenants().is_open(B));
    // A's subscription ends: the next access evicts it
    drop(sub_a);
    message(&relay, C, "did:web:y.example", 13);
    assert_eq!(relay.tenants().open_count(), 2);
    assert!(!relay.tenants().is_open(A));
    assert!(relay.tenants().is_open(B));
    drop(sub_b);
}

// @tg: verifies:: [[openspec:relay-host#Owner files open on demand#Reopen preserves state]]
#[test]
fn open_on_demand_reopen_preserves_state_and_node_time() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay(dir.path(), &[A, B], 1);
    let last = message(&relay, A, "did:web:x.example", 5_000);
    let before = snapshot(relay.tenant(A).unwrap().store());
    message(&relay, B, "did:web:x.example", 10);
    assert!(!relay.tenants().is_open(A), "A was closed");
    let a = relay.tenant(A).unwrap();
    assert_eq!(
        snapshot(a.store()),
        before,
        "records unchanged after reopen"
    );
    drop(a);
    // the wall clock went backwards; node time still moves forward
    let next = message(&relay, A, "did:web:y.example", 1_000);
    assert!(next > last, "next node time {next} > {last}");
}
