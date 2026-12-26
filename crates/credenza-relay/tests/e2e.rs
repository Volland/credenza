//! End to end (m2-relay-relationships task 6.2): a relay hosting two owners, Alice and Bea, and
//! three correspondents, Bob, Carol and Dave, runs onboarding, relationship requests, the node's
//! accept and the owner's nested accept, writes, a peer's cancel and offboarding, with every
//! relationship control message a TSP message sealed with the parties' own keys.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{NODE, NOW, P_URI, from, onboard_owner, write};
use credenza::{CompositeKey, GrantSpec, signed_grant_write, signed_revocation_write};
use credenza_relay::Relay;
use credenza_relay::accept::{
    NestOutcome, NestRequest, NodeAcceptance, NodeCancel, RelationshipRequest,
};
use credenza_relay::keystore::NodeKeystore;
use credenza_relay::offboard::{OffboardOutcome, OffboardRequest};
use credenza_relay::quota::{Arrival, EnvelopeOutcome};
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

/// A hosted owner: its VID, its signing key and the hash of protocol P installed in its file.
struct Owner {
    vid: String,
    key: CompositeKey,
    p: String,
}

/// A correspondent with TSP keys whose VID is also its authoring VID.
struct Peer {
    vid: String,
    key: CompositeKey,
    party: Party,
    wallet: Endpoint,
}

fn peer(name: &str, keys: &NodeKeystore) -> Peer {
    let key = CompositeKey::generate().unwrap();
    let party = Party::generate_peer(
        &cz_crypto::composite::decode_composite_key(
            &key.public_multikey(),
            &cz_crypto::composite::CODES,
        )
        .unwrap(),
        url::Url::parse(&format!("https://{name}.example/tsp")).unwrap(),
    )
    .unwrap();
    let vid = party.vid().to_string();
    let wallet = Endpoint::new(&party).unwrap();
    wallet.know(&keys.party().public()).unwrap();
    Peer {
        vid,
        key,
        party,
        wallet,
    }
}

/// The owner imports the peer's DID, so its records' author resolves.
fn import(relay: &Relay, o: &Owner, p: &Peer, at: i64) {
    let sig = o
        .key
        .sign(&credenza::DidSource::peer(&p.vid).import_request().unwrap())
        .unwrap();
    relay
        .tenant(&o.vid)
        .unwrap()
        .write(&FixedNow(at), |store, at| {
            let out = cz_ingest::import_did(
                store,
                &OwnerSignature {
                    signer: &o.vid,
                    signature: &sig,
                },
                &cz_ingest::DidSource::Peer(&p.vid),
                at,
            )
            .unwrap();
            assert!(
                matches!(out, cz_ingest::ImportOutcome::Imported { .. }),
                "{out:?}"
            );
        });
}

/// The owner delegates relationship acceptance to the node and installs its policy: relationship
/// mode `mode`, with the node allowed to accept.
fn delegate_and_set_policy(relay: &Relay, o: &Owner, mode: &str, at: i64) {
    let spec = GrantSpec {
        issuer: o.vid.clone(),
        grantee: NODE.to_owned(),
        scope_json: format!(
            r#"{{"protocol":"{}","protocolPath":[],"actions":["process","read"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#,
            cz_protocol::RELATIONSHIPS_HASH
        ),
        parent: None,
    };
    let (_, w) = signed_grant_write(&o.key, &spec, at).unwrap();
    let out = relay
        .receive(&o.vid, from(&o.vid, w), NodeTime(at))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    let doc = serde_json::json!({
        "@context": cz_policy::POLICY_CONTEXT,
        "type": "PolicyDocument",
        "relationships": {"mode": mode, "nodeMayAccept": true},
    });
    let w = write(
        &o.key,
        &o.vid,
        (POLICY_URI, POLICY_HASH),
        cz_policy::POLICY_PATH,
        &serde_json::to_vec(&doc).unwrap(),
        cz_policy::POLICY_MEDIA_TYPE,
    );
    let out = relay
        .receive(&o.vid, from(&o.vid, w), NodeTime(at + 1))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
}

/// `p` sends a TSP relationship request to the node VID for owner `o`.
fn ask(relay: &Relay, keys: &NodeKeystore, o: &Owner, p: &Peer, at: i64) -> NodeAcceptance {
    let envelope = p.wallet.request(NODE).unwrap();
    relay
        .relationship_request(
            &RelationshipRequest {
                receiver: &o.vid,
                peer: &p.party.public(),
                envelope: &envelope,
                vp_ok: None,
            },
            keys,
            NodeTime(at),
        )
        .unwrap()
}

/// A node-custody write by `p` in `o`'s file, through the envelope stage first.
fn writes(relay: &Relay, o: &Owner, p: &Peer, body: &str, at: i64) -> IngestOutcome {
    let w = write(
        &p.key,
        &p.vid,
        (P_URI, &o.p),
        "thread",
        body.as_bytes(),
        "application/json",
    );
    let passed = relay
        .envelope(&Arrival {
            receiver: &o.vid,
            sender: &p.vid,
            envelope: &w,
            at: NodeTime(at),
        })
        .unwrap();
    assert_eq!(passed, EnvelopeOutcome::Passed);
    relay
        .receive(&o.vid, from(&p.vid, w), NodeTime(at))
        .unwrap()
}

fn refused_rule(out: &IngestOutcome) -> &str {
    match out {
        IngestOutcome::Refused { rule, .. } => rule,
        other => panic!("{other:?}"),
    }
}

fn state(relay: &Relay, o: &Owner, vid: &str) -> RState {
    let tenant = relay.tenant(&o.vid).unwrap();
    let book = cz_relationship::store::load(tenant.store(), &o.vid, Mode::Auto, false, 0).unwrap();
    state_of(&book, vid)
}

/// The relay's TSP receive path for a message addressed to one of `hosted`.
fn relay_receives(
    keys: &NodeKeystore,
    sender: &Peer,
    hosted: &[String],
    bytes: &[u8],
    at: i64,
) -> Result<Received, cz_tsp::envelope::Refusal> {
    let resolver = StaticResolver::new();
    resolver.publish(sender.party.public(), Vec::new());
    let node = Node {
        party: keys.party(),
        hosted,
        forwards: &[],
        resolver: &resolver,
        context: &NoContext,
        limits: Limits::default(),
    };
    node.receive(bytes, u64::try_from(at).unwrap(), &NoPolicy)
}

/// Alice's core nests her own relationship over Bob's node relationship (design D9) and Bob's
/// owner-custody message then reaches her, held by the relay and opened only by her core.
fn owner_nests(relay: &Relay, keys: &NodeKeystore, alice: &Owner, bob: &Peer, at: i64) {
    let nested = Party::generate_nested(url::Url::parse(ENDPOINT).unwrap());
    let core = Endpoint::new(&nested).unwrap();
    core.know(&bob.party.public()).unwrap();
    let (inner, thread) = core.detached_nested_request(&bob.vid).unwrap();
    let NestOutcome::Carried { outer } = relay
        .nest_for_owner(
            &NestRequest {
                sender: &alice.vid,
                peer: &bob.party.public(),
                nested_vid: nested.vid(),
                inner: &inner,
            },
            keys,
        )
        .unwrap()
    else {
        panic!("not carried")
    };
    let (owner_nested, bob_thread) = bob
        .wallet
        .open(&outer, |m| match m {
            ReceivedTspMessage::RequestRelationship {
                thread_id,
                delivery: ReceivedRelationshipDelivery::Nested { nested_vid },
                ..
            } => Some((nested_vid.clone(), *thread_id)),
            _ => None,
        })
        .unwrap()
        .unwrap();
    let (bob_outer, bob_nested) = bob.wallet.nested_accept(&owner_nested, bob_thread).unwrap();
    let hosted = vec![alice.vid.clone(), nested.vid().to_string()];
    let Received::Held(held) = relay_receives(keys, bob, &hosted, &bob_outer, at).unwrap() else {
        panic!("not held")
    };
    let peer_nested = core
        .open_detached_nested_accept(&bob.vid, NODE, &held.inner, thread)
        .unwrap();
    assert_eq!(peer_nested, bob_nested);
    let msg = bob
        .wallet
        .seal(&bob_nested, nested.vid(), b"for Alice only")
        .unwrap();
    let Received::Held(held) = relay_receives(keys, bob, &hosted, &msg, at + 1).unwrap() else {
        panic!("not held")
    };
    assert!(
        Endpoint::new(keys.party())
            .unwrap()
            .open(&held.inner, |_| ())
            .is_err(),
        "the relay cannot open it"
    );
    let opened = core
        .open(&held.inner, |m| match m {
            ReceivedTspMessage::GenericMessage { message, .. } => Some(message.to_vec()),
            _ => None,
        })
        .unwrap();
    assert_eq!(opened.as_deref(), Some(&b"for Alice only"[..]));
}

// @tg: verifies:: [[openspec:relationships#Cancel ends a relationship immediately#Peer cancels, then writes]]
// @tg: verifies:: [[openspec:relationships#Control messages must be authenticated#Forged cancel cannot end a relationship]]
// @tg: verifies:: [[openspec:relationships#Accepted peers are exactly the admission relationships#Pending peer writes]]
// @tg: verifies:: [[openspec:relationships#Accepted peers are exactly the admission relationships#Accepted peer writes]]
// @tg: verifies:: [[openspec:relationships#Cancel ends a relationship immediately#Messages admitted before the cancel stay]]
#[test]
fn e2e_two_owners_three_correspondents() {
    let dir = tempfile::tempdir().unwrap();
    let keys = NodeKeystore::generate(NODE, ENDPOINT).unwrap();

    // onboarding: two owners on one relay
    let relay = &Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let owner = |host: &str| {
        let o = onboard_owner(relay, host);
        Owner {
            vid: o.owner,
            key: o.key,
            p: o.p,
        }
    };
    let alice = owner("alice.example.org");
    let bea = owner("bea.example.org");
    assert_ne!(alice.vid, bea.vid);
    // Alice lets the node accept; Bea approves every relationship herself
    delegate_and_set_policy(relay, &alice, "auto", NOW + 200);
    delegate_and_set_policy(relay, &bea, "ownerApproved", NOW + 200);

    let bob = peer("bob", &keys);
    let carol = peer("carol", &keys);
    let dave = peer("dave", &keys);
    import(relay, &alice, &bob, NOW + 220);
    import(relay, &alice, &dave, NOW + 221);
    import(relay, &bea, &carol, NOW + 222);
    import(relay, &bea, &dave, NOW + 223);

    // no relationship yet: writes are refused
    assert_eq!(
        refused_rule(&writes(relay, &alice, &bob, r#"{"n":0}"#, NOW + 230)),
        "relationship-required"
    );

    // requests over TSP: the node accepts for Alice and queues for Bea
    for p in [&bob, &dave] {
        let NodeAcceptance::Accepted { receipt, accept } = ask(relay, &keys, &alice, p, NOW + 300)
        else {
            panic!("not accepted")
        };
        assert_eq!(receipt.peer, p.vid);
        let from_node = p
            .wallet
            .open(&accept, |m| match m {
                ReceivedTspMessage::AcceptRelationship { sender, .. } => Some(sender.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(from_node.as_deref(), Some(NODE));
        assert_eq!(state(relay, &alice, &p.vid), RState::Accepted);
    }
    for p in [&carol, &dave] {
        let NodeAcceptance::Recorded {
            receipt,
            notify_owner,
        } = ask(relay, &keys, &bea, p, NOW + 310)
        else {
            panic!("the node accepted under ownerApproved")
        };
        assert!(notify_owner, "Bea's devices are told");
        assert_eq!(receipt.result, StepResult::Applied { s: RState::Pending });
        assert_eq!(state(relay, &bea, &p.vid), RState::Pending);
    }

    // writes: an accepted peer's are admitted, only in the owner it is related to
    let IngestOutcome::Admitted { record: before, .. } =
        writes(relay, &alice, &bob, r#"{"n":1}"#, NOW + 400)
    else {
        panic!("Bob's write was not admitted")
    };
    assert!(matches!(
        writes(relay, &alice, &dave, r#"{"n":2}"#, NOW + 401),
        IngestOutcome::Admitted { .. }
    ));
    for p in [&carol, &dave] {
        assert_eq!(
            refused_rule(&writes(relay, &bea, p, r#"{"n":3}"#, NOW + 402)),
            "relationship-required"
        );
    }

    // the owner's accept: Alice's core nests her relationship over Bob's node relationship
    owner_nests(relay, &keys, &alice, &bob, NOW + 450);

    // a cancel that does not come from the peer it names changes nothing: Bob's cancel
    // presented as Dave's does not open with Dave's keys
    let bob_cancel = bob.wallet.cancel(NODE).unwrap();
    let forged = relay
        .relationship_cancel(
            &RelationshipRequest {
                receiver: &alice.vid,
                peer: &dave.party.public(),
                envelope: &bob_cancel,
                vp_ok: None,
            },
            &keys,
            NodeTime(NOW + 490),
        )
        .unwrap();
    assert_eq!(forged, NodeCancel::NotACancel);
    assert_eq!(state(relay, &alice, &dave.vid), RState::Accepted);
    // nor does it reach an owner whose book holds no relationship with the sender
    let elsewhere = relay
        .relationship_cancel(
            &RelationshipRequest {
                receiver: &bea.vid,
                peer: &bob.party.public(),
                envelope: &bob_cancel,
                vp_ok: None,
            },
            &keys,
            NodeTime(NOW + 491),
        )
        .unwrap();
    assert_eq!(elsewhere, NodeCancel::NotACancel);

    // Bob cancels over TSP: the relationship ends at once
    let NodeCancel::Recorded { receipt } = relay
        .relationship_cancel(
            &RelationshipRequest {
                receiver: &alice.vid,
                peer: &bob.party.public(),
                envelope: &bob_cancel,
                vp_ok: None,
            },
            &keys,
            NodeTime(NOW + 500),
        )
        .unwrap()
    else {
        panic!("Bob's cancel was not recorded")
    };
    assert_eq!(
        receipt.result,
        StepResult::Applied {
            s: RState::Cancelled
        }
    );
    assert_eq!(state(relay, &alice, &bob.vid), RState::Cancelled);
    assert_eq!(
        refused_rule(&writes(relay, &alice, &bob, r#"{"n":4}"#, NOW + 501)),
        "relationship-required"
    );
    // what was admitted before the cancel stays; Dave is untouched
    let tenant = relay.tenant(&alice.vid).unwrap();
    assert!(
        cz_ingest::inspect::record(tenant.store(), &before)
            .unwrap()
            .is_some()
    );
    drop(tenant);
    assert_eq!(state(relay, &alice, &dave.vid), RState::Accepted);
    assert!(matches!(
        writes(relay, &alice, &dave, r#"{"n":5}"#, NOW + 502),
        IngestOutcome::Admitted { .. }
    ));

    // offboarding: Bea revokes the delegation she onboarded with and leaves
    let grant = relay
        .system()
        .registration(&bea.vid)
        .unwrap()
        .unwrap()
        .grant_id;
    let out = relay
        .offboard(
            &OffboardRequest {
                sender: &bea.vid,
                revocation_write: signed_revocation_write(&bea.vid, &bea.key, &grant, NOW + 600)
                    .unwrap(),
            },
            NodeTime(NOW + 600),
        )
        .unwrap();
    assert!(matches!(out, OffboardOutcome::Offboarded { .. }), "{out:?}");
    // Bea is refused as an owner never hosted; Alice is served as before
    let gone = relay
        .envelope(&Arrival {
            receiver: &bea.vid,
            sender: &carol.vid,
            envelope: b"an envelope",
            at: NodeTime(NOW + 601),
        })
        .unwrap();
    assert_eq!(gone, EnvelopeOutcome::UnknownOwner);
    assert!(matches!(
        writes(relay, &alice, &dave, r#"{"n":6}"#, NOW + 602),
        IngestOutcome::Admitted { .. }
    ));
}
