//! m2-tsp-identity task 4.3: the TSP core on wasm32 without the SDK's `async` feature. A direct
//! and a nested round trip over the in-memory carrier, and the browser carrier's resume from a
//! persisted cursor, run under `wasm-bindgen-test` (`scripts/ci.sh`, step "wasm32 TSP core").
//! Native builds compile this file to nothing; the same paths are tested natively in `tsp.rs`.
#![cfg(all(target_family = "wasm", target_os = "unknown"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use cz_model::Custody;
use cz_tsp::carrier::MemoryCarrier;
use cz_tsp::carrier::browser::{
    BrowserCarrier, CursorStore, LAST_EVENT_ID, Mailbox, MemoryCursors,
};
use cz_tsp::envelope::Limits;
use cz_tsp::receive::{NoContext, Node, Received, open_held};
use cz_tsp::seal::seal_for;
use cz_tsp::stage_one::NoPolicy;
use cz_tsp::{Party, StaticResolver, Transport};
use url::Url;
use wasm_bindgen_test::wasm_bindgen_test;

const NODE: &str = "did:web:relay.example.org";
const OWNER: &str = "did:webvh:QmOwner:example.org:alice";
const AGENT: &str = "did:peer:2.agent";
const AT: u64 = 1_800_000_000_000;

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

struct World {
    resolver: StaticResolver,
    node: Party,
    owner: Party,
    agent: Party,
    carrier: MemoryCarrier,
    hosted: Vec<String>,
}

fn world() -> World {
    let resolver = StaticResolver::new();
    let node = Party::generate(NODE, url("https://relay.example.org/tsp"));
    let owner = Party::generate(OWNER, url("https://relay.example.org/tsp"));
    let agent = Party::generate(AGENT, url("https://relay.example.org/tsp"));
    resolver.publish(node.public(), vec![]);
    resolver.publish(owner.public(), vec![NODE.to_string()]);
    resolver.publish(agent.public(), vec![]);
    World {
        resolver,
        node,
        owner,
        agent,
        carrier: MemoryCarrier::new(),
        hosted: vec![OWNER.to_string()],
    }
}

/// Seals `payload` by `custody`, carries it to the node's endpoint and receives it there.
fn deliver(w: &World, custody: Custody, payload: &[u8]) -> Received {
    let sealed = seal_for(
        custody,
        &w.agent,
        &w.owner.public(),
        &w.node.public(),
        payload,
    )
    .unwrap();
    w.carrier.send(&sealed.endpoint, &sealed.bytes).unwrap();
    let mut arrived = w.carrier.drain(w.node.endpoint());
    assert_eq!(arrived.len(), 1);
    let node = Node {
        party: &w.node,
        hosted: &w.hosted,
        forwards: &[],
        resolver: &w.resolver,
        context: &NoContext,
        limits: Limits::default(),
    };
    node.receive(&arrived.remove(0), AT, &NoPolicy).unwrap()
}

#[wasm_bindgen_test]
fn direct_round_trip() {
    let w = world();
    match deliver(&w, Custody::Node, b"{\"direct\":true}") {
        Received::Open(o) => {
            assert_eq!(o.payload, b"{\"direct\":true}");
            assert_eq!(o.sender, AGENT);
            assert_eq!(o.sealed_to(), Custody::Node);
        }
        other => panic!("expected an opened message, got {other:?}"),
    }
}

#[wasm_bindgen_test]
fn nested_round_trip() {
    let w = world();
    let held = match deliver(&w, Custody::Owner, b"{\"nested\":true}") {
        Received::Held(h) => h,
        other => panic!("expected a held message, got {other:?}"),
    };
    assert_eq!(held.receipt.inner_receiver, OWNER);
    let opened = open_held(
        &w.owner,
        &held.inner,
        &w.resolver,
        &NoContext,
        &Limits::default(),
        AT,
    )
    .unwrap();
    assert_eq!(opened.payload, b"{\"nested\":true}");
    assert_eq!(opened.sealed_to(), Custody::Owner);
}

#[wasm_bindgen_test]
fn resume_from_persisted_cursor() {
    let endpoint = url("https://relay.example.org/tsp/inbox");
    let mut relay = Mailbox::new();
    for i in 0..45 {
        relay.push(format!("m{}", i + 1).into_bytes());
    }
    // Acknowledged cursor 41, persisted; the page reloads with a fresh carrier.
    let mut cursors = MemoryCursors::default();
    cursors.save(&endpoint, 41);
    let mut carrier = BrowserCarrier::new(endpoint.clone(), cursors);
    let req = carrier.open();
    assert!(
        req.headers
            .contains(&(LAST_EVENT_ID.to_string(), "41".to_string()))
    );
    assert_eq!(req.url.query(), None);
    let body = relay.stream(&req.headers, &req.url);
    let mut got = Vec::new();
    for piece in body.as_bytes().chunks(5) {
        got.extend(carrier.on_chunk(piece));
    }
    assert_eq!(got.first().map(Vec::as_slice), Some(&b"m42"[..]));
    assert_eq!(got.len(), 4);
    assert_eq!(carrier.cursors().load(&endpoint), Some(45));
}
