//! Node acceptance forms a node-VID relationship (m2-relay-relationships task 5.17).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Hosted, NODE, NOW, P_URI, from, hosted, write};
use credenza::{CompositeKey, GrantSpec, signed_grant_write};
use credenza_relay::accept::{
    NEST_INVALID, NestOutcome, NestRequest, NodeAcceptance, RelationshipRequest,
};
use credenza_relay::keystore::NodeKeystore;
use credenza_relay::tenants::FixedNow;
use cz_ingest::{IngestOutcome, OwnerSignature};
use cz_model::relationship::{Mode, RState, Result as StepResult};
use cz_protocol::system::{POLICY_HASH, POLICY_URI};
use cz_relationship::machine::state_of;
use cz_store::NodeTime;
use cz_tsp::envelope::Limits;
use cz_tsp::keys::{Party, StaticResolver};
use cz_tsp::receive::{NoContext, Node, Received};
use cz_tsp::relationship::Endpoint;
use cz_tsp::stage_one::NoPolicy;
use tsp_sdk::definitions::{ReceivedRelationshipDelivery, ReceivedTspMessage};

const ENDPOINT: &str = "https://relay.example/tsp";

/// A peer with TSP keys whose VID is also its authoring VID, imported by the owner.
struct Peer {
    vid: String,
    key: CompositeKey,
    party: Party,
    wallet: Endpoint,
}

fn peer(h: &Hosted, keys: &NodeKeystore, at: i64) -> Peer {
    let key = CompositeKey::generate().unwrap();
    let party = Party::generate_peer(
        &cz_crypto::composite::decode_composite_key(
            &key.public_multikey(),
            &cz_crypto::composite::CODES,
        )
        .unwrap(),
        url::Url::parse("https://bob.example/tsp").unwrap(),
    )
    .unwrap();
    let vid = party.vid().to_string();
    let wallet = Endpoint::new(&party).unwrap();
    wallet.know(&keys.party().public()).unwrap();
    // the owner imports the peer's DID, so its records' author resolves
    let sig = h
        .key
        .sign(&credenza::DidSource::peer(&vid).import_request().unwrap())
        .unwrap();
    let tenant = h.relay.tenant(&h.owner).unwrap();
    tenant.write(&FixedNow(at), |store, at| {
        let out = cz_ingest::import_did(
            store,
            &OwnerSignature {
                signer: &h.owner,
                signature: &sig,
            },
            &cz_ingest::DidSource::Peer(&vid),
            at,
        )
        .unwrap();
        assert!(
            matches!(out, cz_ingest::ImportOutcome::Imported { .. }),
            "{out:?}"
        );
    });
    Peer {
        vid,
        key,
        party,
        wallet,
    }
}

/// The owner delegates `process` and `read` on `credenza:relationships` to the node.
fn delegate_relationships(h: &Hosted, at: i64) {
    let spec = GrantSpec {
        issuer: h.owner.clone(),
        grantee: NODE.to_owned(),
        scope_json: format!(
            r#"{{"protocol":"{}","protocolPath":[],"actions":["process","read"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#,
            cz_protocol::RELATIONSHIPS_HASH
        ),
        parent: None,
    };
    let (_, w) = signed_grant_write(&h.key, &spec, at).unwrap();
    let out = h
        .relay
        .receive(&h.owner, from(&h.owner, w), NodeTime(at))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
}

/// The owner's policy: relationship mode `auto`, with `nodeMayAccept` as given.
fn policy(h: &Hosted, node_may_accept: bool, at: i64) {
    policy_with(h, node_may_accept, serde_json::json!({}), at);
}

/// The owner's policy as [`policy`], with the members of `extra` (rules, block list) added.
fn policy_with(h: &Hosted, node_may_accept: bool, extra: serde_json::Value, at: i64) {
    let mut doc = serde_json::json!({
        "@context": cz_policy::POLICY_CONTEXT,
        "type": "PolicyDocument",
        "relationships": {"mode": "auto", "nodeMayAccept": node_may_accept},
    });
    for (k, v) in extra.as_object().unwrap() {
        doc[k] = v.clone();
    }
    let w = write(
        &h.key,
        &h.owner,
        (POLICY_URI, POLICY_HASH),
        cz_policy::POLICY_PATH,
        &serde_json::to_vec(&doc).unwrap(),
        cz_policy::POLICY_MEDIA_TYPE,
    );
    let out = h
        .relay
        .receive(&h.owner, from(&h.owner, w), NodeTime(at))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
}

fn ask(h: &Hosted, keys: &NodeKeystore, p: &Peer, at: i64) -> NodeAcceptance {
    let envelope = p.wallet.request(NODE).unwrap();
    h.relay
        .relationship_request(
            &RelationshipRequest {
                receiver: &h.owner,
                peer: &p.party.public(),
                envelope: &envelope,
                vp_ok: None,
            },
            keys,
            NodeTime(at),
        )
        .unwrap()
}

/// A node-custody write by the peer at `thread` of P.
fn peer_writes(h: &Hosted, p: &Peer, body: &str, at: i64) -> IngestOutcome {
    let w = write(
        &p.key,
        &p.vid,
        (P_URI, &h.p),
        "thread",
        body.as_bytes(),
        "application/json",
    );
    h.relay
        .receive(&h.owner, from(&p.vid, w), NodeTime(at))
        .unwrap()
}

fn book_state(h: &Hosted, vid: &str) -> RState {
    let tenant = h.relay.tenant(&h.owner).unwrap();
    let book =
        cz_relationship::store::load(tenant.store(), &h.owner, Mode::Auto, false, 0).unwrap();
    state_of(&book, vid)
}

// @tg: verifies:: [[openspec:relay-host#Node acceptance forms a node-VID relationship#Node accepts while the owner is offline]]
#[test]
fn node_accept_forms_a_node_vid_relationship() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    delegate_relationships(&h, NOW + 200);
    policy(&h, true, NOW + 210);
    let bob = peer(&h, &keys, NOW + 220);
    // no relationship yet: Bob's node-custody write is refused
    let before = peer_writes(&h, &bob, r#"{"n":0}"#, NOW + 230);
    let IngestOutcome::Refused { rule, .. } = &before else {
        panic!("{before:?}")
    };
    assert_eq!(rule, "relationship-required");

    // Bob asks; the owner is offline; the node accepts
    let out = ask(&h, &keys, &bob, NOW + 300);
    let NodeAcceptance::Accepted { receipt, accept } = out else {
        panic!("{out:?}")
    };
    assert_eq!(receipt.peer, bob.vid);
    assert_eq!(
        receipt.result,
        StepResult::Applied {
            s: RState::Accepted
        }
    );
    // the accept is from the node VID, sealed with the node's keys, for Bob's request
    let from_node = bob
        .wallet
        .open(&accept, |m| match m {
            ReceivedTspMessage::AcceptRelationship {
                sender, receiver, ..
            } => Some((sender.clone(), receiver.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(from_node, Some((NODE.to_string(), bob.vid.clone())));
    assert_eq!(book_state(&h, &bob.vid), RState::Accepted);

    // Bob's node-custody writes are now admitted
    let after = peer_writes(&h, &bob, r#"{"n":1}"#, NOW + 400);
    assert!(matches!(after, IngestOutcome::Admitted { .. }), "{after:?}");

    // a retransmitted request is recorded as a duplicate and sends no second accept
    let again = ask(&h, &keys, &bob, NOW + 500);
    let NodeAcceptance::Recorded {
        receipt,
        notify_owner,
    } = again
    else {
        panic!("{again:?}")
    };
    assert!(!notify_owner);
    assert!(
        matches!(receipt.result, StepResult::Ignored { .. }),
        "{receipt:?}"
    );
}

#[test]
fn node_accept_needs_node_may_accept_and_the_delegation() {
    let pending = |out: NodeAcceptance| {
        let NodeAcceptance::Recorded {
            receipt,
            notify_owner,
        } = out
        else {
            panic!("{out:?}")
        };
        assert!(notify_owner, "the owner is told");
        assert_eq!(receipt.result, StepResult::Applied { s: RState::Pending });
    };
    // nodeMayAccept off: pending for the owner
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    delegate_relationships(&h, NOW + 200);
    policy(&h, false, NOW + 210);
    let bob = peer(&h, &keys, NOW + 220);
    pending(ask(&h, &keys, &bob, NOW + 300));
    assert_eq!(book_state(&h, &bob.vid), RState::Pending);

    // nodeMayAccept on, but no delegation over credenza:relationships: pending too
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    policy(&h, true, NOW + 210);
    let bob = peer(&h, &keys, NOW + 220);
    pending(ask(&h, &keys, &bob, NOW + 300));
    let refused = peer_writes(&h, &bob, r#"{"n":1}"#, NOW + 400);
    assert!(
        matches!(refused, IngestOutcome::Refused { .. }),
        "{refused:?}"
    );
}

#[test]
fn node_accept_ignores_what_is_not_the_peers_request() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    delegate_relationships(&h, NOW + 200);
    policy(&h, true, NOW + 210);
    let bob = peer(&h, &keys, NOW + 220);
    let carol = peer(&h, &keys, NOW + 230);
    // Carol's request presented as Bob's does not open under Bob's keys
    let envelope = carol.wallet.request(NODE).unwrap();
    let out = h
        .relay
        .relationship_request(
            &RelationshipRequest {
                receiver: &h.owner,
                peer: &bob.party.public(),
                envelope: &envelope,
                vp_ok: None,
            },
            &keys,
            NodeTime(NOW + 300),
        )
        .unwrap();
    assert_eq!(out, NodeAcceptance::NotARequest);
    assert_eq!(book_state(&h, &bob.vid), RState::None);
    assert_eq!(book_state(&h, &carol.vid), RState::None);
    // another node's keystore is refused
    let other = NodeKeystore::generate("did:webvh:QmOther:other.example.org", ENDPOINT).unwrap();
    let envelope = bob.wallet.request(NODE).unwrap();
    assert!(
        h.relay
            .relationship_request(
                &RelationshipRequest {
                    receiver: &h.owner,
                    peer: &bob.party.public(),
                    envelope: &envelope,
                    vp_ok: None,
                },
                &other,
                NodeTime(NOW + 310),
            )
            .is_err()
    );
}

/// The relay's envelope stage for `bytes`, with the node's keys and the routing table's VIDs for
/// the owner (its own and its nested VID).
fn relay_receives(
    h: &Hosted,
    keys: &NodeKeystore,
    from: &Peer,
    nested: &str,
    bytes: &[u8],
) -> Result<Received, cz_tsp::envelope::Refusal> {
    let resolver = StaticResolver::new();
    resolver.publish(from.party.public(), Vec::new());
    assert_eq!(
        h.relay.system().route(nested).unwrap().as_deref(),
        Some(h.owner.as_str()),
        "the nested VID routes to the owner"
    );
    let hosted = vec![h.owner.clone(), nested.to_string()];
    let node = Node {
        party: keys.party(),
        hosted: &hosted,
        forwards: &[],
        resolver: &resolver,
        context: &NoContext,
        limits: Limits::default(),
    };
    node.receive(bytes, u64::try_from(NOW).unwrap() + 700, &NoPolicy)
}

// @tg: verifies:: [[openspec:relay-host#Node acceptance forms a node-VID relationship#Owner completes the nested relationship]]
#[test]
fn node_accept_owner_completes_the_nested_relationship() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    delegate_relationships(&h, NOW + 200);
    policy(&h, true, NOW + 210);
    let bob = peer(&h, &keys, NOW + 220);
    let NodeAcceptance::Accepted { accept, .. } = ask(&h, &keys, &bob, NOW + 300) else {
        panic!("not accepted")
    };
    bob.wallet.open(&accept, |_| ()).unwrap();

    // the owner's core comes online: it makes its own nested VID and the inner request
    let nested = Party::generate_nested(url::Url::parse(ENDPOINT).unwrap());
    let core = Endpoint::new(&nested).unwrap();
    core.know(&bob.party.public()).unwrap();
    let (inner, thread) = core.detached_nested_request(&bob.vid).unwrap();

    // the relay carries it over Bob's node relationship, from the node VID
    let req = NestRequest {
        sender: &h.owner,
        peer: &bob.party.public(),
        nested_vid: nested.vid(),
        inner: &inner,
    };
    let NestOutcome::Carried { outer } = h.relay.nest_for_owner(&req, &keys).unwrap() else {
        panic!("not carried")
    };
    // Bob's wallet sees a nested request from the owner's nested VID, inside the node relationship
    let (from, owner_nested, bob_thread) = bob
        .wallet
        .open(&outer, |m| match m {
            ReceivedTspMessage::RequestRelationship {
                sender,
                thread_id,
                delivery: ReceivedRelationshipDelivery::Nested { nested_vid },
                ..
            } => Some((sender.clone(), nested_vid.clone(), *thread_id)),
            _ => None,
        })
        .unwrap()
        .unwrap();
    assert_eq!(from, NODE);
    assert_eq!(owner_nested, nested.vid());
    assert_eq!(bob_thread, thread);

    // Bob accepts; the relay holds the nested accept for the owner, opaque
    let (bob_outer, bob_nested) = bob.wallet.nested_accept(&owner_nested, bob_thread).unwrap();
    let Received::Held(held) = relay_receives(&h, &keys, &bob, nested.vid(), &bob_outer).unwrap()
    else {
        panic!("not held")
    };
    assert_eq!(held.receipt.inner_receiver, nested.vid());
    // the owner's core opens it: the nested relationship is formed
    let peer_nested = core
        .open_detached_nested_accept(&bob.vid, NODE, &held.inner, thread)
        .unwrap();
    assert_eq!(peer_nested, bob_nested);

    // Bob's owner-custody message now reaches the owner, held by the relay, opened by the core
    let msg = bob
        .wallet
        .seal(&bob_nested, nested.vid(), b"for the owner only")
        .unwrap();
    let Received::Held(held) = relay_receives(&h, &keys, &bob, nested.vid(), &msg).unwrap() else {
        panic!("not held")
    };
    let node_side = Endpoint::new(keys.party()).unwrap();
    assert!(
        node_side.open(&held.inner, |_| ()).is_err(),
        "the relay cannot open it"
    );
    let opened = core
        .open(&held.inner, |m| match m {
            ReceivedTspMessage::GenericMessage { message, .. } => Some(message.to_vec()),
            _ => None,
        })
        .unwrap();
    assert_eq!(opened.as_deref(), Some(&b"for the owner only"[..]));

    // only a nested relationship request or accept may travel unsealed: signed-only content
    // nested to the owner is refused
    let signer = tsp_sdk::OwnedVid::new_did_peer(url::Url::parse("tsp://").unwrap());
    let plain =
        tsp_sdk::crypto::sign(&signer, Some(&nested.public().to_sdk()), b"readable").unwrap();
    let outer = cz_tsp::relationship::nest(&bob.party, &keys.party().public(), &plain).unwrap();
    let refusal = relay_receives(&h, &keys, &bob, nested.vid(), &outer).unwrap_err();
    assert_eq!(refusal.rule, "seal-suite");
}

#[test]
fn node_accept_nests_only_for_the_owner_and_an_accepted_peer() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    delegate_relationships(&h, NOW + 200);
    policy(&h, false, NOW + 210);
    let bob = peer(&h, &keys, NOW + 220);
    ask(&h, &keys, &bob, NOW + 300); // pending, not accepted
    let nested = Party::generate_nested(url::Url::parse(ENDPOINT).unwrap());
    let core = Endpoint::new(&nested).unwrap();
    core.know(&bob.party.public()).unwrap();
    let (inner, _) = core.detached_nested_request(&bob.vid).unwrap();
    let refused = NestOutcome::Refused {
        reason: NEST_INVALID.into(),
    };
    for sender in [h.owner.as_str(), h.sender.as_str()] {
        let req = NestRequest {
            sender,
            peer: &bob.party.public(),
            nested_vid: nested.vid(),
            inner: &inner,
        };
        assert_eq!(h.relay.nest_for_owner(&req, &keys).unwrap(), refused);
    }
    assert_eq!(h.relay.system().route(nested.vid()).unwrap(), None);
}

// The block list holds at the envelope even for a peer the node has accepted (task 5.18).
// @tg: verifies:: [[openspec:policy-records#Size, quota and block list at the envelope#Blocked sender with relationship]]
#[test]
fn stage_one_blocked_sender_with_a_relationship() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    delegate_relationships(&h, NOW + 200);
    let bob = peer(&h, &keys, NOW + 205);
    policy_with(
        &h,
        true,
        serde_json::json!({
            "blocked": [bob.vid],
            "rules": [{"id": "no-bob", "stage": "envelope",
                       "deny": {"fact": {"pred": "blocked", "who": "sender"}}}],
        }),
        NOW + 210,
    );
    let out = ask(&h, &keys, &bob, NOW + 300);
    assert!(matches!(out, NodeAcceptance::Accepted { .. }), "{out:?}");
    assert_eq!(book_state(&h, &bob.vid), RState::Accepted);
    let at = |t: i64| credenza_relay::quota::Arrival {
        receiver: &h.owner,
        sender: &bob.vid,
        envelope: b"opaque",
        at: NodeTime(t),
    };
    let refused = h.relay.envelope(&at(NOW + 400)).unwrap();
    let credenza_relay::quota::EnvelopeOutcome::Refused { rule, .. } = &refused else {
        panic!("{refused:?}")
    };
    assert_eq!(rule, "no-bob");
    // another sender passes
    let other = h
        .relay
        .envelope(&credenza_relay::quota::Arrival {
            sender: "did:web:carol.example",
            ..at(NOW + 401)
        })
        .unwrap();
    assert_eq!(other, credenza_relay::quota::EnvelopeOutcome::Passed);
}
