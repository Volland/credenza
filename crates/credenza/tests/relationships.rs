//! Relationships through the facade (m2-relay-relationships task 7.1): the owner's core, a facade
//! `Store` with the owner's `TspParty`, requests, receives, approves, declines, cancels and blocks;
//! the peers are TSP endpoints with their own keys, so every control message crosses as a TSP
//! message sealed by its sender.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // `Endpoint::open` lends the message for a lifetime of its own, which a function path cannot
    // take: `|m| request_thread(m)` is not redundant
    clippy::redundant_closure
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use credenza::{
    CompositeKey, DidFetch, DidSource, FetchResponse, HostError, ImportOutcome, IngestOutcome,
    NOT_A_RELATIONSHIP_MESSAGE, OpenMode, OwnerDid, OwnerSignature, RelationshipResult, Resolver,
    Store, TspParty, XWingKey,
};
use cz_resolve::{FetchError, ResolverConfig};
use cz_tsp::keys::{Party, TspKeys};
use cz_tsp::relationship::{Endpoint, request_thread};
use cz_tsp::{DidResolver, Resolver as _};
use tsp_sdk::definitions::ReceivedTspMessage;

const NOW: i64 = 1_800_000_000_000;
const NODE: &str = "did:web:relay.example.org";
const TSP: &str = "https://relay.example.org/tsp";

/// The web as DID resolution sees it: the owner's did:webvh log by URL.
#[derive(Default, Clone)]
struct Web {
    docs: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl DidFetch for Web {
    fn get(&self, url: &str, _limit: u64, _timeout_ms: u64) -> Result<FetchResponse, HostError> {
        Ok(match self.docs.lock().unwrap().get(url).cloned() {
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
        self.docs
            .lock()
            .unwrap()
            .get(url.as_str())
            .cloned()
            .ok_or(FetchError::NotFound)
    }
}

/// The owner's core: its DID (onboarded to a relay, so its TSP keys are published), its party
/// and its store.
struct Core {
    key: CompositeKey,
    did: OwnerDid,
    party: TspParty,
    store: Store,
    _dir: tempfile::TempDir,
}

impl Core {
    fn new(web: &Web, mode: &str) -> Core {
        let key = CompositeKey::generate().unwrap();
        let did = OwnerDid::create(
            "alice.example.org",
            &key,
            &CompositeKey::generate().unwrap(),
            &XWingKey::generate().unwrap(),
            NOW,
        )
        .unwrap();
        let party = TspParty::named(&did.did(), TSP).unwrap();
        let log = did
            .onboard(&party, &[NODE.to_owned()], NOW + 1_000)
            .unwrap();
        web.docs.lock().unwrap().insert(
            cz_identity::WebvhDid::parse(&did.did()).unwrap().log_url(),
            log,
        );
        let dir = tempfile::tempdir().unwrap();
        let store =
            Store::open(dir.path().to_str().unwrap(), &did.did(), OpenMode::Create).unwrap();
        let own = DidSource::webvh(&did.log(), None);
        let sig = OwnerSignature {
            signer: did.did(),
            signature: key.sign(&own.import_request().unwrap()).unwrap(),
        };
        let out = store.import_did(&own, &sig, NOW + 2_000).unwrap();
        assert_eq!(out.outcome, ImportOutcome::Imported, "{out:?}");
        let policy = serde_json::json!({
            "@context": "urn:credenza:context:policy:v1",
            "type": "PolicyDocument",
            "relationships": {"mode": mode},
        });
        let out = store
            .write_policy(&key, &policy.to_string(), NOW + 3_000)
            .unwrap();
        assert_eq!(out.outcome, IngestOutcome::Admitted, "{out:?}");
        Core {
            key,
            did,
            party,
            store,
            _dir: dir,
        }
    }

    fn vid(&self) -> String {
        self.did.did()
    }
}

/// A peer: a did:peer:2 TSP endpoint holding its own keys, which knows the owner's published keys.
struct Peer {
    party: Party,
    wallet: Endpoint,
}

impl Peer {
    fn new(web: &Web, owner: &str) -> Peer {
        let author = cz_crypto::composite::decode_composite_key(
            &CompositeKey::generate().unwrap().public_multikey(),
            &cz_crypto::composite::CODES,
        )
        .unwrap();
        let party =
            Party::generate_peer(&author, url::Url::parse("https://bob.example/tsp").unwrap())
                .unwrap();
        let wallet = Endpoint::new(&party).unwrap();
        wallet.know(&owner_keys(web, owner)).unwrap();
        Peer { party, wallet }
    }

    fn vid(&self) -> String {
        self.party.vid().to_owned()
    }
}

fn owner_keys(web: &Web, owner: &str) -> TspKeys {
    DidResolver::new(web.clone(), ResolverConfig::default())
        .resolve(owner, u64::try_from(NOW + 5_000).unwrap(), false)
        .unwrap()
        .keys
}

fn t(ms: i64) -> i64 {
    NOW + 10_000 + ms
}

fn applied(r: &RelationshipResult, state: &str) {
    assert!(r.applied, "{r:?}");
    assert_eq!(r.state, state, "{r:?}");
    assert!(r.receipt.is_some(), "{r:?}");
}

/// What the peer's wallet makes of a message from the owner.
fn kind(peer: &Peer, bytes: &[u8]) -> &'static str {
    peer.wallet
        .open(bytes, |m| match m {
            ReceivedTspMessage::RequestRelationship { .. } => "request",
            ReceivedTspMessage::AcceptRelationship { .. } => "accept",
            ReceivedTspMessage::CancelRelationship { .. } => "cancel",
            _ => "other",
        })
        .unwrap()
}

// @tg: verifies:: [[openspec:relationships#Outbound requests complete only on the peer's accept#Accept completes the request]]
#[test]
fn relationships_owner_requests_and_the_peer_accepts() {
    let web = Web::default();
    let core = Core::new(&web, "ownerApproved");
    let resolver = Resolver::new();
    let bob = Peer::new(&web, &core.vid());

    let r = core
        .store
        .relationship_request(&core.party, &bob.vid(), &resolver, &web, None, t(100))
        .unwrap();
    applied(&r, "requested");
    let request = r.envelope.unwrap();
    // Bob opens the owner's request and accepts it
    let thread = bob
        .wallet
        .open(&request, |m| request_thread(m))
        .unwrap()
        .unwrap();
    let accept = bob.wallet.accept(&core.vid(), thread).unwrap();
    let r = core
        .store
        .relationship_receive(
            &core.party,
            &bob.vid(),
            &accept,
            &resolver,
            &web,
            None,
            t(200),
        )
        .unwrap();
    applied(&r, "accepted");
    assert_eq!(r.peer, bob.vid());
    assert!(r.envelope.is_none());
    assert_eq!(
        core.store.relationship_state(&bob.vid()).unwrap(),
        "accepted"
    );

    // the owner cancels: the cancel reaches Bob as a TSP cancel of that relationship
    let r = core
        .store
        .relationship_cancel(&core.party, &bob.vid(), &resolver, &web, None, t(300))
        .unwrap();
    applied(&r, "cancelled");
    assert_eq!(kind(&bob, &r.envelope.unwrap()), "cancel");
}

// @tg: verifies:: [[openspec:relationships#Pending requests are approved or declined#Owner approves from a device]]
// @tg: verifies:: [[openspec:relationships#Inbound requests follow the acceptance mode#Owner-approved mode queues]]
#[test]
fn relationships_peer_requests_and_the_owner_approves() {
    let web = Web::default();
    let core = Core::new(&web, "ownerApproved");
    let resolver = Resolver::new();
    let bob = Peer::new(&web, &core.vid());

    let request = bob.wallet.request(&core.vid()).unwrap();
    let r = core
        .store
        .relationship_receive(
            &core.party,
            &bob.vid(),
            &request,
            &resolver,
            &web,
            None,
            t(100),
        )
        .unwrap();
    applied(&r, "pending");
    assert!(
        r.envelope.is_none(),
        "ownerApproved queues without answering"
    );

    let r = core
        .store
        .relationship_approve(&core.party, &bob.vid(), &resolver, &web, None, t(200))
        .unwrap();
    applied(&r, "accepted");
    assert_eq!(kind(&bob, &r.envelope.unwrap()), "accept");

    // Bob cancels over TSP: the owner's core records it
    let cancel = bob.wallet.cancel(&core.vid()).unwrap();
    let r = core
        .store
        .relationship_receive(
            &core.party,
            &bob.vid(),
            &cancel,
            &resolver,
            &web,
            None,
            t(300),
        )
        .unwrap();
    applied(&r, "cancelled");
}

#[test]
fn relationships_auto_mode_answers_with_the_accept() {
    let web = Web::default();
    let core = Core::new(&web, "auto");
    let resolver = Resolver::new();
    let bob = Peer::new(&web, &core.vid());
    let request = bob.wallet.request(&core.vid()).unwrap();
    let r = core
        .store
        .relationship_receive(
            &core.party,
            &bob.vid(),
            &request,
            &resolver,
            &web,
            None,
            t(100),
        )
        .unwrap();
    applied(&r, "accepted");
    assert_eq!(kind(&bob, &r.envelope.unwrap()), "accept");
}

#[test]
fn relationships_decline_and_block() {
    let web = Web::default();
    let core = Core::new(&web, "ownerApproved");
    let resolver = Resolver::new();
    let carol = Peer::new(&web, &core.vid());
    let dave = Peer::new(&web, &core.vid());

    // a declined request tells the peer nothing
    let request = carol.wallet.request(&core.vid()).unwrap();
    applied(
        &core
            .store
            .relationship_receive(
                &core.party,
                &carol.vid(),
                &request,
                &resolver,
                &web,
                None,
                t(100),
            )
            .unwrap(),
        "pending",
    );
    let r = core
        .store
        .relationship_decline(&carol.vid(), None, t(200))
        .unwrap();
    applied(&r, "declined");
    assert!(r.envelope.is_none());
    // declining again is ignored with a named rule
    let again = core
        .store
        .relationship_decline(&carol.vid(), None, t(201))
        .unwrap();
    assert!(!again.applied);
    assert!(again.rule.is_some(), "{again:?}");

    // blocking an accepted peer cancels it, and its next request is ignored
    let request = dave.wallet.request(&core.vid()).unwrap();
    core.store
        .relationship_receive(
            &core.party,
            &dave.vid(),
            &request,
            &resolver,
            &web,
            None,
            t(300),
        )
        .unwrap();
    core.store
        .relationship_approve(&core.party, &dave.vid(), &resolver, &web, None, t(310))
        .unwrap();
    let r = core
        .store
        .relationship_block(&core.party, &dave.vid(), &resolver, &web, None, t(400))
        .unwrap();
    applied(&r, "cancelled");
    assert_eq!(kind(&dave, &r.envelope.unwrap()), "cancel");
    let fresh = Peer {
        wallet: Endpoint::new(&dave.party).unwrap(),
        party: dave.party,
    };
    fresh.wallet.know(&owner_keys(&web, &core.vid())).unwrap();
    let request = fresh.wallet.request(&core.vid()).unwrap();
    let r = core
        .store
        .relationship_receive(
            &core.party,
            &fresh.vid(),
            &request,
            &resolver,
            &web,
            None,
            t(500),
        )
        .unwrap();
    assert!(!r.applied, "{r:?}");
    assert_eq!(
        core.store.relationship_state(&fresh.vid()).unwrap(),
        "cancelled"
    );
}

// @tg: verifies:: [[openspec:relationships#Control messages must be authenticated#Forged accept]]
#[test]
fn relationships_unauthenticated_messages_record_nothing() {
    let web = Web::default();
    let core = Core::new(&web, "auto");
    let resolver = Resolver::new();
    let bob = Peer::new(&web, &core.vid());
    let r = core
        .store
        .relationship_request(&core.party, &bob.vid(), &resolver, &web, None, t(100))
        .unwrap();
    let thread = bob
        .wallet
        .open(&r.envelope.unwrap(), |m| request_thread(m))
        .unwrap()
        .unwrap();
    // an accept that does not verify (one byte changed) changes nothing
    let mut accept = bob.wallet.accept(&core.vid(), thread).unwrap();
    let last = accept.len() - 1;
    accept[last] ^= 1;
    for bytes in [accept.as_slice(), b"not a TSP message".as_slice()] {
        let r = core
            .store
            .relationship_receive(
                &core.party,
                &bob.vid(),
                bytes,
                &resolver,
                &web,
                None,
                t(200),
            )
            .unwrap();
        assert!(!r.applied);
        assert_eq!(r.rule.as_deref(), Some(NOT_A_RELATIONSHIP_MESSAGE));
        assert!(r.receipt.is_none());
    }
    assert_eq!(
        core.store.relationship_state(&bob.vid()).unwrap(),
        "requested"
    );
    // a request presented as another peer's does not open as that peer's
    let carol = Peer::new(&web, &core.vid());
    let request = bob.wallet.request(&core.vid()).unwrap();
    let r = core
        .store
        .relationship_receive(
            &core.party,
            &carol.vid(),
            &request,
            &resolver,
            &web,
            None,
            t(250),
        )
        .unwrap();
    assert!(!r.applied);
    assert_eq!(r.rule.as_deref(), Some(NOT_A_RELATIONSHIP_MESSAGE));
    assert_eq!(core.store.relationship_state(&carol.vid()).unwrap(), "none");
    // the store belongs to its owner's party only
    let other = TspParty::pairwise(&core.key, TSP).unwrap();
    assert!(
        core.store
            .relationship_request(&other, &bob.vid(), &resolver, &web, None, t(300))
            .is_err()
    );
}
