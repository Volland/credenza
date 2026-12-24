//! The resolver seam filled by identity resolution (m2-tsp-identity notes N8): `DidResolver`
//! resolves VIDs through `cz-resolve` and reads the TSP keys, endpoint and route from the DID
//! document; pairwise parties are `did:peer:2` identifiers resolved without network.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use chacha20::ChaCha20Rng;
use cz_crypto::composite::CompositeSigningKey;
use cz_identity::route_service;
use cz_model::Custody;
use cz_resolve::{Fetch, FetchError, ResolverConfig, Url as HttpsUrl};
use cz_tsp::envelope::Limits;
use cz_tsp::receive::{NoContext, open_held};
use cz_tsp::seal::{seal_raw, seal_to_owner};
use cz_tsp::{DidResolver, Pairwise, Party, Resolver};
use rand_core::SeedableRng;
use serde_json::Value;
use url::Url;

const NODE: &str = "did:web:relay.example.org";
const OWNER: &str = "did:web:alice.example.org";
const AT: u64 = 1_800_000_000_000;

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

/// A DID host: serves documents by URL and counts every request.
#[derive(Default)]
struct Host {
    docs: Mutex<BTreeMap<String, Vec<u8>>>,
    asked: Mutex<Vec<String>>,
}

impl Host {
    fn serve(&self, url: &str, doc: &Value) {
        self.docs
            .lock()
            .unwrap()
            .insert(url.to_string(), serde_json::to_vec(doc).unwrap());
    }

    fn requests(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl Fetch for Host {
    fn get(&self, url: &HttpsUrl, _limit: usize, _t: Duration) -> Result<Vec<u8>, FetchError> {
        self.asked.lock().unwrap().push(url.as_str().to_string());
        self.docs
            .lock()
            .unwrap()
            .get(url.as_str())
            .cloned()
            .ok_or(FetchError::NotFound)
    }
}

/// The relay (`NODE`) and an owner on `did:web` whose document routes through it.
struct World {
    host: Host,
    node: Party,
    owner: Party,
}

fn world() -> World {
    let host = Host::default();
    let node = Party::generate(NODE, url("https://relay.example.org/tsp"));
    let owner = Party::generate(OWNER, url("https://relay.example.org/tsp"));
    let author = CompositeSigningKey::generate(&mut rng(1)).public_key();
    host.serve(
        "https://relay.example.org/.well-known/did.json",
        &node.document(&author).unwrap(),
    );
    let mut doc = owner.document(&author).unwrap();
    doc["service"]
        .as_array_mut()
        .unwrap()
        .push(route_service(OWNER, &[NODE]));
    host.serve("https://alice.example.org/.well-known/did.json", &doc);
    World { host, node, owner }
}

#[test]
fn did_web_keys_endpoint_and_route_come_from_the_document() {
    let w = world();
    let r = DidResolver::new(&w.host, ResolverConfig::default());
    let owner = r.resolve(OWNER, AT, false).unwrap();
    assert_eq!(
        owner.keys,
        w.owner.public(),
        "the envelope keys the SDK holds"
    );
    assert_eq!(owner.route, vec![NODE.to_string()]);
    let node = r.resolve(NODE, AT, false).unwrap();
    assert_eq!(node.keys, w.node.public());
    assert!(node.route.is_empty());
}

#[test]
fn seal_to_owner_follows_the_resolved_route() {
    let w = world();
    let r = DidResolver::new(&w.host, ResolverConfig::default());
    let sender = Pairwise::generate(&mut rng(2), url("https://relay.example.org/tsp")).unwrap();
    let sealed =
        seal_to_owner(Custody::Owner, sender.party(), OWNER, &r, AT, false, b"{}").unwrap();
    assert_eq!(sealed.to, NODE);
    assert_eq!(sealed.endpoint, url("https://relay.example.org/tsp"));
}

#[test]
fn refresh_resolves_past_the_ttl_cache() {
    let w = world();
    let r = DidResolver::new(&w.host, ResolverConfig::default());
    r.resolve(OWNER, AT, false).unwrap();
    r.resolve(OWNER, AT + 1000, false).unwrap();
    assert_eq!(w.host.requests(), 1, "inside the TTL, one request");
    r.resolve(OWNER, AT + 2000, true).unwrap();
    assert_eq!(w.host.requests(), 2, "refresh fetched again");
}

#[test]
fn pairwise_parties_round_trip_without_network() {
    let host = Host::default();
    let r = DidResolver::new(&host, ResolverConfig::default());
    let endpoint = url("https://relay.example.org/tsp");
    let a = Pairwise::generate(&mut rng(3), endpoint.clone()).unwrap();
    let b = Pairwise::generate(&mut rng(4), endpoint).unwrap();
    assert!(a.vid().starts_with("did:peer:2.V"));
    assert_ne!(a.vid(), b.vid());
    let to_b = r.resolve(b.vid(), AT, false).unwrap();
    assert_eq!(to_b.keys, b.party().public());
    let bytes = seal_raw(a.party(), &to_b.keys, b"hello").unwrap();
    let opened = open_held(b.party(), &bytes, &r, &NoContext, &Limits::default(), AT).unwrap();
    assert_eq!(opened.payload, b"hello");
    assert_eq!(opened.sender, a.vid());
    assert_eq!(
        host.requests(),
        0,
        "did:peer:2 resolves from the identifier"
    );
    // The document lists the composite author key as #key-1, the SDK keys as #key-2 and #key-3.
    let doc = a.document().unwrap();
    assert_eq!(
        cz_identity::hybrid_keys(&doc).unwrap().authentication.id,
        format!("{}#key-1", a.vid())
    );
    // Debug shows the identifier only.
    assert!(!format!("{a:?}").contains("author"));
}

#[test]
fn documents_without_tsp_methods_are_unresolvable() {
    let host = Host::default();
    let seal = cz_crypto::seal::SealPrivateKey::from_seed(&[9; 32]).public_key();
    let author = CompositeSigningKey::generate(&mut rng(5)).public_key();
    host.serve(
        "https://relay.example.org/.well-known/did.json",
        &cz_identity::hybrid_document(NODE, &author, &seal),
    );
    let r = DidResolver::new(&host, ResolverConfig::default());
    let e = r.resolve(NODE, AT, false).unwrap_err();
    assert_eq!(e.vid, NODE);
    assert!(e.reason.contains("TSP"), "{e}");
    // An unknown method is refused before any request.
    assert!(r.resolve("did:key:z6Mk", AT, false).is_err());
    assert_eq!(host.requests(), 1);
}
