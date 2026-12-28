//! TSP end to end through the facade (m2-tsp-identity task 4.1, design "Evidence"): an owner's
//! core (a facade `Store` with the owner's `TspParty`), senders (pairwise facade parties with
//! their own composite keys), and a relay fixture. Every message is sealed through the facade's
//! send path (`seal_to_owner` with a `Resolver` over an in-memory host fetch serving the DID
//! documents and the owner's did:webvh log, published by `OwnerDid::onboard`), and every owner
//! message is opened and admitted by `Store::receive`.
//!
//! There is no relay crate yet, so the relay is a fixture over `cz-tsp`: `cz_tsp::receive::Node`
//! with its own `cz_tsp::DidResolver` over the same host, holding owner-custody messages, opening
//! node-custody ones and admitting them with `cz_tsp::admit::Admission` into the owner's store
//! on the relay (a second store of the owner, set up through the facade).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use credenza::{
    CompositeKey, Custody, DidFetch, DidSource, FetchResponse, GrantSpec, HostError, ImportOutcome,
    IngestOutcome, Inputs, OpenMode, OwnerDid, OwnerSignature, ReceiveOutcome, ReceiveResult,
    Resolver, Sealed, Store, TspParty, XWingKey, chunk_data, data_cid, protocol_hash,
    seal_to_owner, signed_message,
};
use cz_resolve::{FetchError, ResolverConfig};
use cz_store::tiramemsu::Value;
use cz_store::{NodeTime, OwnerStore};
use cz_tsp::admit::{Admission, Admitted};
use cz_tsp::receive::{NoContext, Node, Opened, Received};
use cz_tsp::stage_one::NoPolicy;
use cz_tsp::{DidResolver, Party};

/// 2027-01-15T08:00:00Z.
const NOW: i64 = 1_800_000_000_000;
const NODE: &str = "did:web:relay.example.org";
const NODE2: &str = "did:web:relay2.example.org";
const HOP: &str = "did:web:hop.example.net";
const TSP: &str = "https://relay.example.org/tsp";
const MAIL: &str = "https://example.org/mail";

const PROTOCOL: &str = r#"{"@context": "urn:credenza:context:protocol:v1", "type": "CredenzaProtocol",
  "uri": "https://example.org/mail", "structure": {
    "thread": {"$actions": [{"who": "anyone", "can": ["create"]}],
               "dataFormats": ["application/json"], "custody": "node"},
    "diary": {"$actions": [{"who": "anyone", "can": ["create"]}],
              "dataFormats": ["application/json"], "custody": "owner"},
    "granted": {"$actions": [], "dataFormats": ["application/json"], "custody": "owner"},
    "app": {"$actions": [], "dataFormats": ["application/json"], "custody": "node"},
    "big": {"$actions": [{"who": "anyone", "can": ["create"]}],
            "dataFormats": ["application/octet-stream"], "custody": "owner",
            "maxSize": 8388608}}}"#;

fn at(ms: i64) -> i64 {
    NOW + 10_000 + ms
}

fn tsp_at(ms: i64) -> u64 {
    u64::try_from(at(ms)).unwrap()
}

// --- the DID host -------------------------------------------------------------------------------

/// The web as DID resolution sees it: documents and logs by URL, every request counted. Serves
/// both the facade (`DidFetch`) and the relay fixture (`cz_resolve::Fetch`).
#[derive(Default, Clone)]
struct Web {
    docs: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Web {
    fn serve(&self, url: &str, body: Vec<u8>) {
        self.docs.lock().unwrap().insert(url.to_owned(), body);
    }

    fn requests(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    fn body(&self, url: &str) -> Option<Vec<u8>> {
        self.asked.lock().unwrap().push(url.to_owned());
        self.docs.lock().unwrap().get(url).cloned()
    }
}

impl DidFetch for Web {
    fn get(&self, url: &str, _limit: u64, _timeout_ms: u64) -> Result<FetchResponse, HostError> {
        Ok(match self.body(url) {
            Some(body) => FetchResponse {
                status: 200,
                location: None,
                body,
                failure: None,
            },
            None => FetchResponse {
                status: 404,
                location: None,
                body: Vec::new(),
                failure: None,
            },
        })
    }
}

impl cz_resolve::Fetch for Web {
    fn get(&self, url: &cz_resolve::Url, _: usize, _: Duration) -> Result<Vec<u8>, FetchError> {
        self.body(url.as_str()).ok_or(FetchError::NotFound)
    }
}

// --- parties ----------------------------------------------------------------------------------

/// A relay's node party (`did:web`), its `did.json` served at its host.
fn relay_party(web: &Web, vid: &str) -> Party {
    let host = vid.trim_start_matches("did:web:");
    let party = Party::generate(
        vid,
        url::Url::parse(&format!("https://{host}/tsp")).unwrap(),
    );
    let author = cz_crypto::composite::decode_composite_key(
        &CompositeKey::generate().unwrap().public_multikey(),
        &cz_crypto::composite::CODES,
    )
    .unwrap();
    web.serve(
        &format!("https://{host}/.well-known/did.json"),
        serde_json::to_vec(&party.document(&author).unwrap()).unwrap(),
    );
    party
}

/// A sender: a pairwise facade party for its own composite author key.
struct Sender {
    key: CompositeKey,
    party: TspParty,
}

impl Sender {
    fn new() -> Sender {
        let key = CompositeKey::generate().unwrap();
        let party = TspParty::pairwise(&key, TSP).unwrap();
        Sender { key, party }
    }

    fn vid(&self) -> String {
        self.party.vid()
    }

    /// A signed `create` at `path`, with `data` inline or (`inline` false) named by CID only.
    fn message(&self, path: &str, grant: Option<&str>, data: &[u8], inline: bool) -> Vec<u8> {
        let format = if path == "big" {
            "application/octet-stream"
        } else {
            "application/json"
        };
        let mut m = serde_json::json!({
            "op": "create",
            "author": self.vid(),
            "protocol": {"uri": MAIL, "hash": protocol_hash(PROTOCOL).unwrap()},
            "path": [path],
            "dateCreated": "2027-01-15T08:00:00Z",
            "dataCid": data_cid(data),
            "dataFormat": format,
        });
        if let Some(g) = grant {
            m["grant"] = g.into();
        }
        let m = m.to_string();
        let sig = self.key.sign_message(&m).unwrap();
        signed_message(&m, &sig, inline.then_some(data)).unwrap()
    }
}

/// The owner: a did:webvh DID onboarded to its relay (route published), its TSP party.
struct Owner {
    key: CompositeKey,
    did: OwnerDid,
    party: TspParty,
}

fn log_url(did: &str) -> String {
    cz_identity::WebvhDid::parse(did).unwrap().log_url()
}

impl Owner {
    fn new(web: &Web, route: &[&str]) -> Owner {
        let key = CompositeKey::generate().unwrap();
        let update = CompositeKey::generate().unwrap();
        let did = OwnerDid::create(
            "alice.example.org",
            &key,
            &update,
            &XWingKey::generate().unwrap(),
            NOW,
        )
        .unwrap();
        let party = TspParty::named(&did.did(), TSP).unwrap();
        let owner = Owner { key, did, party };
        owner.onboard(web, route, NOW + 1000);
        owner
    }

    fn vid(&self) -> String {
        self.did.did()
    }

    /// Publishes the owner's TSP methods and `route` in a new log version, served at the log URL.
    fn onboard(&self, web: &Web, route: &[&str], now: i64) {
        let route: Vec<String> = route.iter().map(|s| (*s).to_owned()).collect();
        let log = self.did.onboard(&self.party, &route, now).unwrap();
        web.serve(&log_url(&self.vid()), log);
    }

    fn sign(&self, source: &DidSource) -> OwnerSignature {
        OwnerSignature {
            signer: self.vid(),
            signature: self.key.sign(&source.import_request().unwrap()).unwrap(),
        }
    }

    /// The owner's store under `root`: its own log and the senders' DIDs imported, the mail
    /// protocol installed.
    fn store(&self, root: &Path, senders: &[String]) -> Store {
        let store = Store::open(root.to_str().unwrap(), &self.vid(), OpenMode::Create).unwrap();
        let own = DidSource::webvh(&self.did.log(), None);
        let out = store
            .import_did(&own, &self.sign(&own), NOW + 2000)
            .unwrap();
        assert_eq!(out.outcome, ImportOutcome::Imported, "{out:?}");
        for s in senders {
            let source = DidSource::peer(s);
            let out = store
                .import_did(&source, &self.sign(&source), NOW + 2000)
                .unwrap();
            assert_eq!(out.outcome, ImportOutcome::Imported, "{out:?}");
        }
        let p = store
            .install_protocol(&self.key, PROTOCOL, NOW + 3000)
            .unwrap();
        assert_eq!(p.outcome, IngestOutcome::Admitted, "{p:?}");
        store
    }

    /// Grants `grantee` `create` at `path`.
    fn grant(&self, store: &Store, grantee: &str, path: &str) -> String {
        let spec = GrantSpec {
            issuer: self.vid(),
            grantee: grantee.to_owned(),
            scope_json: format!(
                r#"{{"protocol":"{}","protocolPath":["{path}"],"actions":["create"],
                     "validFrom":"2027-01-01T00:00:00Z"}}"#,
                protocol_hash(PROTOCOL).unwrap()
            ),
            parent: None,
        };
        let g = store
            .issue_grant(&self.key, &spec, None, NOW + 4000)
            .unwrap();
        assert_eq!(g.result.outcome, IngestOutcome::Admitted, "{g:?}");
        g.grant_id
    }
}

fn related(vids: &[String]) -> Inputs {
    Inputs::from_json(&serde_json::json!({ "relationships": vids }).to_string()).unwrap()
}

// --- the relay fixture ----------------------------------------------------------------------------

/// A relay: its node party, the owners it hosts and the relays it forwards to, resolving through
/// its own `DidResolver` over the same host.
struct Relay {
    party: Party,
    hosted: Vec<String>,
    forwards: Vec<String>,
    resolver: DidResolver<Web>,
}

impl Relay {
    fn new(web: &Web, vid: &str, hosted: &[String], forwards: &[&str]) -> Relay {
        Relay {
            party: relay_party(web, vid),
            hosted: hosted.to_vec(),
            forwards: forwards.iter().map(|s| (*s).to_owned()).collect(),
            resolver: DidResolver::new(web.clone(), ResolverConfig::default()),
        }
    }

    fn receive(&self, sealed: &Sealed, now: i64) -> Received {
        assert_eq!(sealed.to, self.party.vid(), "addressed to this relay");
        assert_eq!(sealed.endpoint, self.party.endpoint().to_string());
        Node {
            party: &self.party,
            hosted: &self.hosted,
            forwards: &self.forwards,
            resolver: &self.resolver,
            context: &NoContext,
            limits: cz_tsp::Limits::default(),
        }
        .receive(&sealed.bytes, u64::try_from(now).unwrap(), &NoPolicy)
        .unwrap()
    }

    /// A held owner-custody message's opaque inner bytes, for the owner's mailbox.
    fn hold(&self, sealed: &Sealed, now: i64) -> Vec<u8> {
        match self.receive(sealed, now) {
            Received::Held(h) => {
                assert_eq!(h.receipt.inner_receiver, self.hosted[0]);
                h.inner
            }
            other => panic!("expected a held message, got {other:?}"),
        }
    }

    /// Admits an opened node-custody message into the owner's store on the relay, at `root`;
    /// with the `sender` statement of the record it admitted.
    fn admit(
        &self,
        root: &Path,
        owner: &str,
        opened: &Opened,
        related: &[String],
        now: i64,
    ) -> (Admitted, Option<String>) {
        let host = Arc::new(cz_store_native::NativeHost::new(root));
        let store = OwnerStore::open(host, owner, cz_store::OpenMode::Write).unwrap();
        let mut base = cz_ingest::InputsBuilder::new();
        for v in related {
            base = base.relationship(v);
        }
        let base = base.build().unwrap();
        let mut assembler = cz_tsp::chunk::Assembler::new(
            cz_tsp::Limits::default().inline,
            cz_tsp::chunk::AssemblyWindow::default(),
        );
        let admitted = Admission {
            store: &store,
            inputs: cz_tsp::admit::Inputs::Composed {
                base: &base,
                node: Some(self.party.vid()),
            },
        }
        .admit(opened, &mut assembler, NodeTime(now))
        .unwrap();
        let sender = match &admitted {
            Admitted::Ingested(IngestOutcomeOf::Admitted { record, .. }) => {
                Some(sender_of(&store, &cz_store::vocab::record_iri(record)))
            }
            _ => None,
        };
        (admitted, sender)
    }
}

use cz_ingest::IngestOutcome as IngestOutcomeOf;

/// The `sender` statement of an item.
fn sender_of(store: &OwnerStore, iri: &str) -> String {
    let view = store.db().now();
    let s = view.encode(&Value::iri(iri)).unwrap().unwrap();
    let p = view
        .encode(&Value::iri(cz_store::vocab::SENDER))
        .unwrap()
        .unwrap();
    match view
        .decode(view.triples(Some(s), Some(p), None).unwrap()[0].o)
        .unwrap()
    {
        Value::Str(s) => s,
        other => panic!("{other:?}"),
    }
}

/// The world of one test: the host, the owner onboarded to `NODE`, its core store and its relay.
struct World {
    dir: tempfile::TempDir,
    web: Web,
    owner: Owner,
    relay: Relay,
    /// The sender's resolver (its cache survives between sends).
    resolver: Resolver,
}

impl World {
    fn new(route: &[&str]) -> World {
        let web = Web::default();
        let owner = Owner::new(&web, route);
        let relay = Relay::new(&web, NODE, &[owner.vid()], &[]);
        World {
            dir: tempfile::tempdir().unwrap(),
            web,
            owner,
            relay,
            resolver: Resolver::new(),
        }
    }

    fn core_root(&self) -> std::path::PathBuf {
        self.dir.path().join("core")
    }

    fn relay_root(&self) -> std::path::PathBuf {
        self.dir.path().join("relay")
    }

    /// Seals through the facade's send path.
    fn seal(&self, custody: Custody, from: &Sender, payload: &[u8], ms: i64) -> Sealed {
        seal_to_owner(
            custody,
            &from.party,
            &self.owner.vid(),
            &self.resolver,
            &self.web,
            tsp_at(ms),
            false,
            payload,
        )
        .unwrap()
    }

    /// The owner's core receives a held message.
    fn receive(&self, core: &Store, inner: &[u8], inputs: &Inputs, ms: i64) -> ReceiveResult {
        // The owner core resolves with its own resolver.
        let resolver = Resolver::new();
        core.receive(
            &self.owner.party,
            inner,
            &resolver,
            &self.web,
            Some(inputs),
            at(ms),
        )
        .unwrap()
    }
}

fn admitted(r: &ReceiveResult) -> String {
    assert_eq!(r.outcome, ReceiveOutcome::Admitted, "{r:?}");
    r.record_cid.clone().unwrap()
}

// --- delivery ---------------------------------------------------------------------------------

/// Direct delivery: a node-custody message is sealed to the owner's relay (the route's only hop),
/// which opens it (`sealedTo = node`) and admits it into the owner's store on the relay.
// @tg: verifies:: [[openspec:tsp-messaging#Sealing follows custody#Node-custody message]]
#[test]
fn direct_delivery_to_the_relay() {
    let w = World::new(&[NODE]);
    let bob = Sender::new();
    drop(w.owner.store(&w.relay_root(), &[bob.vid()]));
    let s = w.seal(
        Custody::Node,
        &bob,
        &bob.message("thread", None, b"{}", true),
        0,
    );
    assert_eq!(s.to, NODE);
    let Received::Open(o) = w.relay.receive(&s, at(0)) else {
        panic!("a node-custody message opens at the relay")
    };
    assert_eq!(o.sealed_to(), cz_model::Custody::Node);
    assert_eq!(o.sender, bob.vid());
    let (out, sender) = w
        .relay
        .admit(&w.relay_root(), &w.owner.vid(), &o, &[bob.vid()], at(1));
    assert!(
        matches!(out, Admitted::Ingested(IngestOutcomeOf::Admitted { .. })),
        "{out:?}"
    );
    assert_eq!(sender, Some(bob.vid()));
}

/// Nested delivery: an owner-custody message is sealed end to end to the owner, nested in an
/// outer message to the relay; the relay holds the opaque inner message, and the owner's core
/// opens it (`sealedTo = owner`) and admits it.
// @tg: verifies:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay#Owner opens the inner message]]
#[test]
fn nested_delivery_to_the_owner_core() {
    let w = World::new(&[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("diary", None, b"{}", true),
        0,
    );
    assert_eq!(s.to, NODE);
    let Received::Held(h) = w.relay.receive(&s, at(0)) else {
        panic!("an owner-custody message is held")
    };
    assert_eq!(h.receipt.sender, bob.vid());
    assert_eq!(h.receipt.inner_receiver, w.owner.vid());
    let r = w.receive(&core, &h.inner, &related(&[bob.vid()]), 1);
    admitted(&r);
    assert_eq!(r.sender, Some(bob.vid()));
    // Only the owner of the store receives into it.
    let other = TspParty::named("did:web:mallory.example.org", TSP).unwrap();
    let e = core
        .receive(&other, &h.inner, &Resolver::new(), &w.web, None, at(2))
        .unwrap_err();
    assert_eq!(e.code(), "DidInvalid");
}

/// Routed delivery: the owner's published route `[HOP, NODE]` sends the message in routed mode to
/// the intermediary, which forwards it nested to the owner's relay, which holds it for the owner.
// @tg: verifies:: [[openspec:tsp-messaging#Routes come from the owner's DID document#Route through the owner's relay]]
#[test]
fn routed_delivery_through_the_published_route() {
    let w = World::new(&[HOP, NODE]);
    let hop = Relay::new(&w.web, HOP, &[], &[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let resolved = w
        .resolver
        .resolve(&w.web, &w.owner.vid(), tsp_at(0), false)
        .unwrap();
    assert_eq!(resolved.route, vec![HOP.to_owned(), NODE.to_owned()]);
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("diary", None, b"{}", true),
        0,
    );
    assert_eq!(s.to, HOP);
    let Received::Forward(f) = hop.receive(&s, at(0)) else {
        panic!("the intermediary forwards")
    };
    let f = Sealed {
        to: f.to,
        endpoint: f.endpoint.to_string(),
        bytes: f.bytes,
    };
    let inner = w.relay.hold(&f, at(0));
    admitted(&w.receive(&core, &inner, &related(&[bob.vid()]), 1));
}

/// A stale route: the owner moved to another relay; the sender's cached route still names the old
/// one, which answers that it no longer hosts the owner, and the sender seals again with
/// `refresh`, which resolves the new route.
// @tg: verifies:: [[openspec:tsp-messaging#Routes come from the owner's DID document#Stale route]]
#[test]
fn stale_route_is_resolved_again_with_refresh() {
    let w = World::new(&[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let payload = bob.message("diary", None, b"{}", true);
    // The sender resolved the owner before it moved.
    assert_eq!(
        w.resolver
            .resolve(&w.web, &w.owner.vid(), tsp_at(0), false)
            .unwrap()
            .route,
        vec![NODE.to_owned()]
    );
    let new_relay = Relay::new(&w.web, NODE2, &[w.owner.vid()], &[]);
    w.owner.onboard(&w.web, &[NODE2], at(1000));
    // The old relay no longer hosts the owner.
    let old = Relay {
        party: w.relay.party.clone(),
        hosted: Vec::new(),
        forwards: Vec::new(),
        resolver: DidResolver::new(w.web.clone(), ResolverConfig::default()),
    };
    let s = w.seal(Custody::Owner, &bob, &payload, 2000);
    assert_eq!(s.to, NODE, "the cached route");
    assert!(matches!(
        old.receive(&s, at(2000)),
        Received::UnknownOwner { .. }
    ));
    let requests = w.web.requests();
    let again = seal_to_owner(
        Custody::Owner,
        &bob.party,
        &w.owner.vid(),
        &w.resolver,
        &w.web,
        tsp_at(2000),
        true,
        &payload,
    )
    .unwrap();
    assert!(w.web.requests() > requests, "refresh fetched the log again");
    assert_eq!(again.to, NODE2);
    let inner = new_relay.hold(&again, at(2000));
    admitted(&w.receive(&core, &inner, &related(&[bob.vid()]), 2001));
}

// --- chunks -----------------------------------------------------------------------------------

fn document(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// Bob uploads `doc` in chunks, owner custody, through the relay to the owner's core.
fn upload(w: &World, core: &Store, from: &Sender, chunks: &[Vec<u8>], inputs: &Inputs, ms: i64) {
    for c in chunks {
        let s = w.seal(Custody::Owner, from, c, ms);
        let inner = w.relay.hold(&s, at(ms));
        let r = w.receive(core, &inner, inputs, ms);
        assert_eq!(r.outcome, ReceiveOutcome::Pending, "{r:?}");
    }
}

/// Data above the inline limit travels in chunks sealed like messages; the message names it by
/// CID, and the owner's core admits it once every chunk arrived.
// @tg: verifies:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks#Chunked upload assembles]]
#[test]
fn chunked_upload_assembles_at_the_owner_core() {
    let w = World::new(&[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let inputs = related(&[bob.vid()]);
    let doc = document((2 << 20) + 1);
    let chunks = chunk_data(&doc).unwrap();
    assert_eq!(chunks.len(), 3);
    assert!(chunk_data(b"small").unwrap().is_empty());
    upload(&w, &core, &bob, &chunks, &inputs, 0);
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("big", None, &doc, false),
        1,
    );
    let inner = w.relay.hold(&s, at(1));
    let r = w.receive(&core, &inner, &inputs, 1);
    let cid = admitted(&r);
    let row: serde_json::Value =
        serde_json::from_str(&core.read(&cid, None, Some(&inputs), at(2)).unwrap()).unwrap();
    assert_eq!(row["row"]["record"]["author"], bob.vid());
    assert_eq!(row["row"]["record"]["path"], serde_json::json!(["big"]));
    assert!(core.expire_uploads(at(3_600_000)).unwrap().is_empty());
}

/// An upload whose message never arrives expires 10 minutes of node time after its first chunk,
/// with one `(admission, data-incomplete)` receipt.
// @tg: verifies:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks#Incomplete upload expires]]
#[test]
fn incomplete_upload_times_out() {
    let w = World::new(&[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let doc = document((2 << 20) + 1);
    let chunks = chunk_data(&doc).unwrap();
    upload(&w, &core, &bob, &chunks[..2], &related(&[bob.vid()]), 0);
    assert!(core.expire_uploads(at(599_999)).unwrap().is_empty());
    let receipts = core.expire_uploads(at(600_000)).unwrap();
    assert_eq!(receipts.len(), 1);
    assert!(core.expire_uploads(at(1_200_000)).unwrap().is_empty());
}

/// Chunks of the same data from another sender are another assembly: Bob's message completes
/// Bob's upload only, and Carol's expires on its own.
// @tg: verifies:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks#Chunks from another sender are not mixed]]
#[test]
fn chunks_from_two_senders_are_not_mixed() {
    let w = World::new(&[NODE]);
    let (bob, carol) = (Sender::new(), Sender::new());
    let core = w.owner.store(&w.core_root(), &[bob.vid(), carol.vid()]);
    let inputs = related(&[bob.vid(), carol.vid()]);
    let doc = document((2 << 20) + 1);
    let chunks = chunk_data(&doc).unwrap();
    upload(&w, &core, &bob, &chunks[..2], &inputs, 0);
    // Carol sends the chunk Bob still lacks: it does not complete Bob's upload.
    upload(&w, &core, &carol, &chunks[2..], &inputs, 1);
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("big", None, &doc, false),
        2,
    );
    let inner = w.relay.hold(&s, at(2));
    let r = w.receive(&core, &inner, &inputs, 2);
    assert_eq!(r.outcome, ReceiveOutcome::Pending, "{r:?}");
    // Bob's last chunk completes Bob's upload, and the waiting message is admitted with it.
    let s = w.seal(Custody::Owner, &bob, &chunks[2], 3);
    let inner = w.relay.hold(&s, at(3));
    let r = w.receive(&core, &inner, &inputs, 3);
    let cid = admitted(&r);
    let row: serde_json::Value =
        serde_json::from_str(&core.read(&cid, None, Some(&inputs), at(4)).unwrap()).unwrap();
    assert_eq!(row["row"]["record"]["author"], bob.vid(), "{row}");
    // Carol's lone chunk expires as her own upload.
    let receipts = core.expire_uploads(at(1 + 600_000)).unwrap();
    assert_eq!(receipts.len(), 1);
}

// --- replay -----------------------------------------------------------------------------------

/// The same message delivered twice, before and after the grant it was admitted under is revoked,
/// is a duplicate: the original admission stands and nothing is written again. A new message
/// after the revocation is refused.
// @tg: verifies:: [[openspec:tsp-messaging#Replays are idempotent#Same message twice]]
// @tg: verifies:: [[openspec:tsp-messaging#Replays are idempotent#Replay after revocation]]
#[test]
fn replay_before_and_after_revocation() {
    let w = World::new(&[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let grant = w.owner.grant(&core, &bob.vid(), "granted");
    let inputs = related(&[bob.vid()]);
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("granted", Some(&grant), br#"{"n":1}"#, true),
        0,
    );
    let inner = w.relay.hold(&s, at(0));
    let first = w.receive(&core, &inner, &inputs, 1);
    let cid = admitted(&first);
    assert!(first.witness_json.unwrap().contains(&grant));
    // Before revocation: a duplicate.
    let again = w.receive(&core, &inner, &inputs, 2);
    assert_eq!(again.outcome, ReceiveOutcome::Existing, "{again:?}");
    assert_eq!(again.record_cid.as_deref(), Some(cid.as_str()));
    let revoked = core
        .revoke_grant(&w.owner.vid(), &w.owner.key, &grant, None, at(3))
        .unwrap();
    assert_eq!(revoked.outcome, IngestOutcome::Admitted, "{revoked:?}");
    // After revocation: still a duplicate, not evaluated again.
    let replay = w.receive(&core, &inner, &inputs, 4);
    assert_eq!(replay.outcome, ReceiveOutcome::Existing, "{replay:?}");
    assert_eq!(replay.record_cid.as_deref(), Some(cid.as_str()));
    // A new message under the revoked grant is refused.
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("granted", Some(&grant), br#"{"n":2}"#, true),
        5,
    );
    let inner = w.relay.hold(&s, at(5));
    let fresh = w.receive(&core, &inner, &inputs, 6);
    assert_eq!(fresh.outcome, ReceiveOutcome::Refused, "{fresh:?}");
}

// --- local apps -------------------------------------------------------------------------------

/// An app on the bindings holds its own agent VID (a facade pairwise party) and writes to its
/// owner's store on the relay as a TSP message sealed through the facade's send path; the relay
/// admits it under the agent's grant, with the agent VID as the record's sender.
// @tg: verifies:: [[openspec:tsp-messaging#TSP is the only party-to-party protocol#A local app is an agent VID]]
#[test]
fn a_local_app_writes_as_its_agent_vid() {
    let w = World::new(&[NODE]);
    let app = Sender::new();
    assert!(app.vid().starts_with("did:peer:2."));
    let grant = {
        let relay_store = w.owner.store(&w.relay_root(), &[app.vid()]);
        w.owner.grant(&relay_store, &app.vid(), "app")
    };
    let s = w.seal(
        Custody::Node,
        &app,
        &app.message("app", Some(&grant), br#"{"note":"from the app"}"#, true),
        0,
    );
    assert_eq!(s.to, NODE);
    let Received::Open(o) = w.relay.receive(&s, at(0)) else {
        panic!("a node-custody message opens at the relay")
    };
    assert_eq!(o.sender, app.vid());
    let (out, sender) = w
        .relay
        .admit(&w.relay_root(), &w.owner.vid(), &o, &[app.vid()], at(1));
    let Admitted::Ingested(IngestOutcomeOf::Admitted { record, witness }) = out else {
        panic!("{out:?}")
    };
    assert_eq!(
        witness,
        cz_model::Witness::GrantChain {
            ids: vec![grant.clone()]
        }
    );
    assert_eq!(sender, Some(app.vid()));
    let host = Arc::new(cz_store_native::NativeHost::new(w.relay_root()));
    let store = OwnerStore::open(host, &w.owner.vid(), cz_store::OpenMode::Read).unwrap();
    let rec = cz_ingest::inspect::record(&store, &record)
        .unwrap()
        .unwrap();
    assert_eq!(rec.author.as_deref(), Some(app.vid().as_str()));
    assert_eq!(rec.admitted_grants, vec![grant]);
}

// --- resolution and onboarding ------------------------------------------------------------------

/// Onboarding publishes the owner's TSP methods and route in its did:webvh log; the resolver
/// reads them through the host fetch and keeps them for the TTL.
// @tg: verifies:: [[openspec:identity-resolution#Routes are published in the owner document#Route after onboarding]]
#[test]
fn onboarding_publishes_the_route_and_resolution_caches_it() {
    let w = World::new(&[NODE]);
    let r = w
        .resolver
        .resolve(&w.web, &w.owner.vid(), tsp_at(0), false)
        .unwrap();
    assert_eq!(r.vid, w.owner.vid());
    assert_eq!(r.route, vec![NODE.to_owned()]);
    assert_eq!(r.endpoint, TSP);
    let n = w.web.requests();
    w.resolver
        .resolve(&w.web, &w.owner.vid(), tsp_at(1000), false)
        .unwrap();
    assert_eq!(w.web.requests(), n, "inside the TTL, no request");
    // A did:peer:2 resolves from the identifier, without a request.
    let bob = Sender::new();
    let p = w
        .resolver
        .resolve(&w.web, &bob.vid(), tsp_at(0), false)
        .unwrap();
    assert_eq!(p.endpoint, TSP);
    assert!(p.route.is_empty());
    assert_eq!(w.web.requests(), n);
    // A missing document is typed.
    let e = w
        .resolver
        .resolve(&w.web, "did:web:nowhere.example.org", tsp_at(0), false)
        .unwrap_err();
    assert_eq!(e.code(), "Unresolvable");
    // An owner without a route cannot be sent to.
    let e = seal_to_owner(
        Custody::Node,
        &bob.party,
        NODE,
        &w.resolver,
        &w.web,
        tsp_at(0),
        false,
        b"{}",
    )
    .unwrap_err();
    assert_eq!(e.code(), "NoRoute");
    // Onboarding takes the owner's own party only.
    let e = w
        .owner
        .did
        .onboard(&bob.party, &[NODE.to_owned()], at(5000))
        .unwrap_err();
    assert_eq!(e.code(), "DidInvalid");
    // The documents name the keys by fragment, and no secret appears in a party's Debug.
    let doc: serde_json::Value =
        serde_json::from_str(&bob.party.document_json(&bob.key).unwrap()).unwrap();
    assert_eq!(doc["id"], bob.vid());
    assert_eq!(
        format!("{:?}", bob.party),
        format!("TspParty {{ vid: {:?}, .. }}", bob.vid())
    );
}

// --- mailbox operations (m2-mailbox task 5.11) ----------------------------------------------------

/// An agent pulls the owner's mailbox over TSP: its `pull`, sealed end to end to the owner and
/// held by the relay, is answered by the owner's core (`Mailbox`), never stored, and the reply
/// sealed back to the agent carries what the grantee's local pull returns.
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox replies are sealed to the sender#Agent pulls over TSP]]
#[test]
fn agent_pulls_the_owner_mailbox_over_tsp() {
    use cz_mailbox::wire::{self, Filter, WireOp};

    let w = World::new(&[NODE]);
    let bob = Sender::new();
    let core = w.owner.store(&w.core_root(), &[bob.vid()]);
    let agent = relay_party(&w.web, "did:web:agent.example.org");
    let hash = protocol_hash(PROTOCOL).unwrap();
    let spec = GrantSpec {
        issuer: w.owner.vid(),
        grantee: agent.vid().to_owned(),
        scope_json: format!(
            r#"{{"protocol":"{hash}","protocolPath":["diary"],"actions":["read","process"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#
        ),
        parent: None,
    };
    let grant = core
        .issue_grant(&w.owner.key, &spec, None, NOW + 4000)
        .unwrap()
        .grant_id;
    // bob's diary entry reaches the owner's core
    let s = w.seal(
        Custody::Owner,
        &bob,
        &bob.message("diary", None, b"{}", true),
        0,
    );
    let diary = admitted(&w.receive(&core, &w.relay.hold(&s, at(0)), &related(&[bob.vid()]), 1));
    let local = core
        .mailbox_pull(
            0,
            &format!(r#"{{"protocol":"{hash}"}}"#),
            50,
            Some(&grant),
            None,
            at(2),
        )
        .unwrap();

    // the agent's pull travels like any owner-custody message
    let op = WireOp::Pull {
        cursor: 0,
        filter: Filter {
            protocol: Some(hash.clone()),
            sender: None,
        },
        limit: 50,
    };
    let payload = wire::encode_op(&op, Some(&grant));
    let agent_resolver = DidResolver::new(w.web.clone(), ResolverConfig::default());
    let sealed = cz_tsp::seal::seal_to_owner(
        cz_model::Custody::Owner,
        &agent,
        &w.owner.vid(),
        &agent_resolver,
        tsp_at(2),
        false,
        &payload,
    )
    .unwrap();
    let sealed = Sealed {
        to: sealed.to,
        endpoint: sealed.endpoint.to_string(),
        bytes: sealed.bytes,
    };
    let inner = match w.relay.receive(&sealed, at(2)) {
        Received::Held(h) => h.inner,
        other => panic!("expected a held operation, got {other:?}"),
    };
    let r = w.receive(&core, &inner, &related(&[bob.vid()]), 2);
    assert_eq!(r.outcome, ReceiveOutcome::Mailbox, "{r:?}");
    assert_eq!(r.sender.as_deref(), Some(agent.vid()));
    assert_eq!((r.record_cid.as_ref(), r.receipt.as_ref()), (None, None));

    // the agent opens the reply: the owner sent it, and it is the grantee's local pull
    let opened = cz_tsp::receive::open_held(
        &agent,
        r.reply.as_deref().unwrap(),
        &agent_resolver,
        &NoContext,
        &cz_tsp::Limits::default(),
        tsp_at(3),
    )
    .unwrap();
    assert_eq!(opened.sender, w.owner.vid());
    let reply = wire::decode_reply(&opened.payload).unwrap();
    assert_eq!(
        reply,
        serde_json::from_str::<serde_json::Value>(&local).unwrap()
    );
    assert_eq!(reply["es"][0]["hash"], diary);
    // the operation added no entry
    assert_eq!(
        core.mailbox_pull(0, "", 50, None, None, at(4)).unwrap(),
        core.mailbox_pull(0, "", 50, None, None, at(2)).unwrap()
    );
}
