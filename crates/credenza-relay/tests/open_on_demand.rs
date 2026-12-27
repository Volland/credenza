//! Owner files open on demand, with an LRU of handles and P11 subscription leases
//! (m2-relay-relationships task 5.6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use credenza_relay::Relay;
use credenza_relay::system::Registration;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use credenza_relay::tenants::{FixedNow, NodeClock};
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

/// The pool's node clock, moved by hand.
struct Clock(AtomicI64);

impl NodeClock for Clock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

fn clocked(relay: &Relay, t: i64) -> Arc<Clock> {
    let c = Arc::new(Clock(AtomicI64::new(t)));
    relay.tenants().set_clock(c.clone());
    c
}

/// `owner` subscribes as `holder` for `ttl` ms at node time `t`; no handle is kept.
fn subscribe(relay: &Relay, owner: &str, holder: &str, t: i64, ttl: i64) -> i64 {
    relay
        .tenant(owner)
        .unwrap()
        .subscribe(&FixedNow(t), holder, ttl)
        .unwrap()
}

// @tg: verifies:: [[openspec:relay-host#Owner files open on demand#Busy files are not evicted]]
#[test]
fn open_on_demand_never_evicts_a_file_with_a_live_subscription_lease() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay(dir.path(), &[A, B, C], 2);
    let clock = clocked(&relay, 10);
    message(&relay, A, "did:web:x.example", 10);
    message(&relay, B, "did:web:x.example", 11);
    // both open files hold a live subscription lease, and no handle outside the pool
    assert_eq!(
        subscribe(&relay, A, "did:web:sub-a.example", 12, 1_000),
        1_012
    );
    assert_eq!(
        subscribe(&relay, B, "did:web:sub-b.example", 13, 5_000),
        5_013
    );
    clock.0.store(14, Ordering::Relaxed);
    message(&relay, C, "did:web:x.example", 14);
    assert_eq!(relay.tenants().open_count(), 3, "C opened above the cap");
    assert_eq!(relay.tenants().capacity_warnings(), 1);
    // A's lease expires: the next access evicts A, not B, whose lease is still live
    clock.0.store(2_000, Ordering::Relaxed);
    message(&relay, C, "did:web:y.example", 2_000);
    assert_eq!(relay.tenants().open_count(), 2);
    assert!(!relay.tenants().is_open(A), "A's lease expired at 1012");
    assert!(relay.tenants().is_open(B) && relay.tenants().is_open(C));
}

#[test]
fn open_on_demand_skips_a_subscribed_file_for_the_next_least_recently_used() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay(dir.path(), &[A, B, C], 2);
    let _clock = clocked(&relay, 20);
    message(&relay, A, "did:web:x.example", 10);
    message(&relay, B, "did:web:x.example", 11);
    subscribe(&relay, A, "did:web:sub-a.example", 12, 1_000);
    message(&relay, B, "did:web:y.example", 13);
    // A is the least recently used, but subscribed: B goes instead
    message(&relay, C, "did:web:x.example", 14);
    assert!(relay.tenants().is_open(A) && relay.tenants().is_open(C));
    assert!(!relay.tenants().is_open(B));
    assert_eq!(relay.tenants().capacity_warnings(), 0);
}

#[test]
fn open_on_demand_unsubscribe_makes_a_file_idle_before_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay(dir.path(), &[A, B, C], 2);
    let _clock = clocked(&relay, 20);
    message(&relay, A, "did:web:x.example", 10);
    message(&relay, B, "did:web:x.example", 11);
    subscribe(&relay, A, "did:web:sub-1.example", 12, 1_000);
    subscribe(&relay, A, "did:web:sub-2.example", 13, 1_000);
    let a = relay.tenant(A).unwrap();
    assert_eq!(
        a.subscriptions(20).unwrap(),
        vec![
            ("did:web:sub-1.example".to_string(), 1_012),
            ("did:web:sub-2.example".to_string(), 1_013)
        ]
    );
    // one of two subscribers leaves: still busy
    assert!(
        a.unsubscribe(&FixedNow(14), "did:web:sub-1.example")
            .unwrap()
    );
    assert!(
        !a.unsubscribe(&FixedNow(15), "did:web:sub-1.example")
            .unwrap()
    );
    assert!(a.subscribed_at(20));
    assert!(
        a.unsubscribe(&FixedNow(16), "did:web:sub-2.example")
            .unwrap()
    );
    assert!(!a.subscribed_at(20));
    drop(a);
    message(&relay, B, "did:web:y.example", 17);
    message(&relay, C, "did:web:x.example", 18);
    assert!(
        !relay.tenants().is_open(A),
        "A is idle once both subscribers left"
    );
}

#[test]
fn open_on_demand_subscription_lease_survives_a_restart_and_writes_no_statement() {
    let dir = tempfile::tempdir().unwrap();
    let before;
    {
        let relay = relay(dir.path(), &[A], 4);
        message(&relay, A, "did:web:x.example", 10);
        before = snapshot(relay.tenant(A).unwrap().store());
        let t = relay.tenant(A).unwrap().store().last_t().unwrap();
        subscribe(&relay, A, "did:web:sub-a.example", 12, 1_000);
        // the claim's transaction records a tx row and no statement
        assert_eq!(relay.tenant(A).unwrap().store().last_t().unwrap(), t + 1);
        assert_eq!(
            snapshot(relay.tenant(A).unwrap().store()),
            before,
            "a lease is not a statement"
        );
    }
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    let clock = clocked(&relay, 500);
    let a = relay.tenant(A).unwrap();
    assert!(a.subscribed_at(clock.now_ms()), "the reopened file is busy");
    assert_eq!(
        a.subscriptions(500).unwrap(),
        vec![("did:web:sub-a.example".to_string(), 1_012)]
    );
    assert!(
        a.subscriptions(1_012).unwrap().is_empty(),
        "live while at < expiry"
    );
    assert_eq!(snapshot(a.store()), before);
}
