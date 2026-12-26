//! The system file holds only routing, quotas and registry (m2-relay-relationships task 5.3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use credenza_relay::Relay;
use credenza_relay::system::{PREDICATES, Registration};
use credenza_relay::tenants::NodeClock;
use cz_model::relationship::{Actor, Event, Mode};
use cz_relationship::machine::{new_book, step};

const NODE: &str = "did:webvh:relay.example:node";

struct Fixed(i64);
impl NodeClock for Fixed {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

// @tg: verifies:: [[openspec:relay-host#The system file holds only routing, quotas and registry#System file contents]]
#[test]
fn system_file_holds_no_owner_content() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    let owners: Vec<String> = (0..10)
        .map(|i| format!("did:webvh:relay.example:owner{i}"))
        .collect();
    let mut owner_content: Vec<String> = Vec::new();
    for (i, owner) in owners.iter().enumerate() {
        let t = relay
            .host_owner(&Registration {
                owner_vid: owner.clone(),
                grant_id: format!("zQmGrant{i}"),
                onboarded_at: 1,
                offboarded_at: None,
            })
            .unwrap();
        relay
            .system()
            .add_route(&format!("did:web:agent{i}.example"), owner)
            .unwrap();
        let mut book = new_book(owner, Mode::Auto, false, 1000);
        for m in 0..100 {
            let peer = format!("did:web:peer-{i}-{m}.example");
            let e = Event::RecvRequest {
                peer: peer.clone(),
                auth_ok: true,
                vp_ok: None,
                outer: None,
            };
            t.write(&Fixed(10), |store, now| {
                let (after, r) = step(&book, Actor::Node, u64::try_from(now.0).unwrap(), &e);
                let iri = cz_relationship::store::record(store, Actor::Node, &e, &book, &after, &r)
                    .unwrap();
                owner_content.push(iri);
                book = after;
            });
            owner_content.push(peer);
        }
    }
    assert_eq!(
        owner_content.len(),
        2000,
        "1000 messages: a receipt and a peer each"
    );
    let dump = relay.system().dump().unwrap();
    assert!(!dump.is_empty());
    for (s, p, o) in &dump {
        assert!(
            PREDICATES.iter().any(|q| p == &format!("Iri({q:?})")),
            "unexpected statement {s} {p} {o}"
        );
    }
    let text = format!("{dump:?}");
    for c in &owner_content {
        assert!(
            !text.contains(c.as_str()),
            "owner content {c} in the system file"
        );
    }
    for needle in [
        "urn:cz:record",
        "urn:cz:receipt",
        "credenza:relationships",
        "dataCid",
    ] {
        assert!(!text.contains(needle), "{needle} in the system file");
    }
}

// @tg: verifies:: [[openspec:relay-host#The system file holds only routing, quotas and registry#Routing lookup]]
#[test]
fn system_file_routing_opens_only_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    {
        let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
        for o in ["did:webvh:r:alice", "did:webvh:r:bob"] {
            relay
                .host_owner(&Registration {
                    owner_vid: o.into(),
                    grant_id: "g".into(),
                    onboarded_at: 1,
                    offboarded_at: None,
                })
                .unwrap();
        }
        relay
            .system()
            .add_route("did:web:alice-agent.example", "did:webvh:r:alice")
            .unwrap();
    }
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    let t = relay.for_receiver("did:web:alice-agent.example").unwrap();
    assert_eq!(t.owner_vid(), "did:webvh:r:alice");
    assert!(relay.tenants().is_open("did:webvh:r:alice"));
    assert!(
        !relay.tenants().is_open("did:webvh:r:bob"),
        "no other owner file was opened"
    );
}
