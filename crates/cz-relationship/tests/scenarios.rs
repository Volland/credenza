//! The `relationships` scenarios that the machine alone decides, one test each
//! (m2-relay-relationships task 8.2). The Lean proofs and the differential corpus cover the same
//! cells; these name each scenario of the spec in Rust.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::State;
use cz_model::relationship::{Actor, Book, Event, Mode, RState, Receipt, Result as StepResult};
use cz_relationship::machine::{accepted_set, entry_of, new_book, run, state_of, step};
use cz_relationship::tsp::{Effect, effects};
use cz_relationship::with_relationships;

const OWNER: &str = "did:webvh:owner.example";
const BOB: &str = "did:web:bob.example";
const CAROL: &str = "did:web:carol.example";
const EVE: &str = "did:web:eve.example";
const MALLORY: &str = "did:web:mallory.example";
const PAIR: &str = "did:peer:2.Bob-pairwise";

fn book(mode: Mode) -> Book {
    new_book(OWNER, mode, false, 10_000)
}

fn recv(peer: &str, vp_ok: Option<bool>) -> Event {
    Event::RecvRequest {
        peer: peer.into(),
        auth_ok: true,
        vp_ok,
        outer: None,
    }
}

fn nested(peer: &str, outer: &str) -> Event {
    Event::RecvRequest {
        peer: peer.into(),
        auth_ok: true,
        vp_ok: None,
        outer: Some(outer.into()),
    }
}

fn accept(peer: &str) -> Event {
    Event::RecvAccept {
        peer: peer.into(),
        auth_ok: true,
    }
}

fn ignored(r: &Receipt) -> &str {
    match &r.result {
        StepResult::Ignored { rule } => rule,
        StepResult::Applied { s } => panic!("applied: {s:?}"),
    }
}

fn applied(r: &Receipt) -> RState {
    match r.result {
        StepResult::Applied { s } => s,
        StepResult::Ignored { ref rule } => panic!("ignored: {rule}"),
    }
}

/// A book in which `peer` is accepted (the owner asked and the peer accepted) at node time `t`.
fn with_accepted(b: &Book, peer: &str, t: u64) -> Book {
    run(
        b,
        Actor::Owner,
        &[(t, Event::Request { peer: peer.into() }), (t, accept(peer))],
    )
    .0
}

/// Whether admission would see `peer` as related: the relationships of the admission state.
fn admitted_as_related(b: &Book, peer: &str) -> bool {
    let empty = State {
        owner: OWNER.into(),
        protocols: vec![],
        grants: vec![],
        revoked: vec![],
        records: vec![],
        relationships: vec![],
        facts: vec![],
        max_depth: 8,
    };
    with_relationships(&empty, b)
        .relationships
        .iter()
        .any(|v| v == peer)
}

// @tg: verifies:: [[openspec:relationships#Relationship state is a closed machine per peer#Unknown peer starts at none]]
#[test]
fn unknown_peer_starts_at_none() {
    let b = book(Mode::Auto);
    let stranger = "did:peer:2.Ez6Mk-a";
    assert_eq!(state_of(&b, stranger), RState::None);
    assert!(!accepted_set(&b).contains(stranger));
    assert!(!admitted_as_related(&b, stranger));
}

// @tg: verifies:: [[openspec:relationships#Relationship state is a closed machine per peer#Request from the owner's own VID]]
#[test]
fn request_from_the_owners_own_vid() {
    let b = book(Mode::Auto);
    let (after, r) = step(&b, Actor::Owner, 10, &recv(OWNER, None));
    assert_eq!(after, b);
    assert_eq!(ignored(&r), "relationship-self");
}

// @tg: verifies:: [[openspec:relationships#Outbound requests complete only on the peer's accept#Crossed requests]]
#[test]
fn crossed_requests() {
    // under ownerApproved a first request would queue; a crossed one does not wait
    let b = book(Mode::OwnerApproved);
    let (b, _) = step(&b, Actor::Owner, 10, &Event::Request { peer: BOB.into() });
    assert_eq!(state_of(&b, BOB), RState::Requested);
    let (b, r) = step(&b, Actor::Owner, 20, &recv(BOB, None));
    assert_eq!(applied(&r), RState::Accepted);
    assert_eq!(state_of(&b, BOB), RState::Accepted);
}

// @tg: verifies:: [[openspec:relationships#Outbound requests complete only on the peer's accept#Unsolicited accept]]
#[test]
fn unsolicited_accept() {
    let b = book(Mode::Auto);
    let (after, r) = step(&b, Actor::Owner, 10, &accept(BOB));
    assert_eq!(after, b);
    assert_eq!(ignored(&r), "relationship-no-request");
}

// @tg: verifies:: [[openspec:relationships#Duplicate control messages are idempotent#Retransmitted accept]]
#[test]
fn retransmitted_accept() {
    let b = book(Mode::Auto);
    let (b, _) = step(&b, Actor::Owner, 10, &Event::Request { peer: BOB.into() });
    let (b, first) = step(&b, Actor::Owner, 20, &accept(BOB));
    assert_eq!(applied(&first), RState::Accepted);
    let (again, second) = step(&b, Actor::Owner, 30, &accept(BOB));
    assert_eq!(ignored(&second), "relationship-duplicate");
    assert_eq!(again, b);
    assert_eq!(entry_of(&again, BOB).since, 20);
}

// @tg: verifies:: [[openspec:relationships#Nested relationships require an accepted outer relationship#Pairwise VID under an accepted peer]]
#[test]
fn pairwise_vid_under_an_accepted_peer() {
    let b = with_accepted(&book(Mode::OwnerApproved), BOB, 10);
    let (b, r) = step(&b, Actor::Owner, 20, &nested(PAIR, BOB));
    assert_eq!(applied(&r), RState::Accepted);
    assert_eq!(entry_of(&b, PAIR).outer.as_deref(), Some(BOB));
}

// @tg: verifies:: [[openspec:relationships#Nested relationships require an accepted outer relationship#Pairwise VID under a stranger]]
#[test]
fn pairwise_vid_under_a_stranger() {
    let q = "did:peer:2.Q";
    let (b, _) = step(
        &book(Mode::OwnerApproved),
        Actor::Owner,
        10,
        &recv(CAROL, None),
    );
    assert_eq!(state_of(&b, CAROL), RState::Pending);
    let (after, r) = step(&b, Actor::Owner, 20, &nested(q, CAROL));
    assert_eq!(ignored(&r), "relationship-outer-required");
    assert_eq!(state_of(&after, q), RState::None);
}

// @tg: verifies:: [[openspec:relationships#Inbound requests follow the acceptance mode#Auto acceptance]]
#[test]
fn auto_acceptance() {
    let before = book(Mode::Auto);
    let e = recv(BOB, None);
    let (b, r) = step(&before, Actor::Owner, 50, &e);
    assert_eq!(applied(&r), RState::Accepted);
    assert_eq!(entry_of(&b, BOB).since, 50);
    assert_eq!(
        effects(&before, &e, &r),
        [Effect::SendAccept {
            peer: BOB.into(),
            outer: None
        }]
    );
}

// @tg: verifies:: [[openspec:relationships#Inbound requests follow the acceptance mode#Relay without delegation queues]]
#[test]
fn relay_without_delegation_queues() {
    let before = book(Mode::Auto); // nodeMayAccept = false
    let e = recv(BOB, None);
    let (b, r) = step(&before, Actor::Node, 50, &e);
    assert_eq!(applied(&r), RState::Pending);
    assert_eq!(
        effects(&before, &e, &r),
        [Effect::NotifyOwner { peer: BOB.into() }]
    );
    // until an owner device approves
    let (b, r) = step(
        &b,
        Actor::Owner,
        60,
        &Event::Approve {
            peer: BOB.into(),
            by: Actor::Owner,
        },
    );
    assert_eq!(applied(&r), RState::Accepted);
    assert_eq!(state_of(&b, BOB), RState::Accepted);
}

fn over_18() -> Mode {
    Mode::VpGated {
        pred: "over-18".into(),
    }
}

// @tg: verifies:: [[openspec:relationships#VP-gated acceptance requires a verified presentation#Request without a presentation]]
#[test]
fn request_without_a_presentation() {
    let b = book(over_18());
    let (after, r) = step(&b, Actor::Owner, 10, &recv(BOB, None));
    assert_eq!(ignored(&r), "relationship-vp-required");
    assert_eq!(after, b);
    assert_eq!(state_of(&after, BOB), RState::None);
}

// @tg: verifies:: [[openspec:relationships#VP-gated acceptance requires a verified presentation#Presentation fails the predicate]]
#[test]
fn presentation_fails_the_predicate() {
    let b = book(over_18());
    let (after, r) = step(&b, Actor::Owner, 10, &recv(BOB, Some(false)));
    assert_eq!(ignored(&r), "relationship-vp-invalid");
    assert_ne!(state_of(&after, BOB), RState::Accepted);
}

// @tg: verifies:: [[openspec:relationships#VP-gated acceptance requires a verified presentation#Presentation satisfies the predicate]]
#[test]
fn presentation_satisfies_the_predicate() {
    // `vp_ok = Some(true)`: the presentation verified at hybrid strength and met the predicate
    let (b, r) = step(&book(over_18()), Actor::Owner, 10, &recv(BOB, Some(true)));
    assert_eq!(applied(&r), RState::Accepted);
    assert_eq!(state_of(&b, BOB), RState::Accepted);
}

// @tg: verifies:: [[openspec:relationships#Pending requests are approved or declined#Node approval without delegation]]
#[test]
fn node_approval_without_delegation() {
    let (b, _) = step(
        &book(Mode::OwnerApproved),
        Actor::Node,
        10,
        &recv(BOB, None),
    );
    assert_eq!(state_of(&b, BOB), RState::Pending);
    let (after, r) = step(
        &b,
        Actor::Node,
        20,
        &Event::Approve {
            peer: BOB.into(),
            by: Actor::Node,
        },
    );
    assert_eq!(ignored(&r), "relationship-node-not-delegated");
    assert_eq!(after, b);
}

// @tg: verifies:: [[openspec:relationships#Pending requests are approved or declined#Decline of an accepted peer]]
#[test]
fn decline_of_an_accepted_peer() {
    let b = with_accepted(&book(Mode::Auto), BOB, 10);
    let (after, r) = step(&b, Actor::Owner, 20, &Event::Decline { peer: BOB.into() });
    assert_eq!(ignored(&r), "relationship-not-pending");
    assert_eq!(state_of(&after, BOB), RState::Accepted);
    // ending it takes a cancel
    let (after, r) = step(&b, Actor::Owner, 30, &Event::Cancel { peer: BOB.into() });
    assert_eq!(applied(&r), RState::Cancelled);
    assert_eq!(state_of(&after, BOB), RState::Cancelled);
}

// @tg: verifies:: [[openspec:relationships#Cancel ends a relationship immediately#Owner cancel cascades to nested VIDs]]
#[test]
fn owner_cancel_cascades_to_nested_vids() {
    let b = with_accepted(&book(Mode::Auto), BOB, 10);
    let (b, _) = step(&b, Actor::Owner, 20, &nested(PAIR, BOB));
    assert_eq!(state_of(&b, PAIR), RState::Accepted);
    let (b, _) = step(&b, Actor::Owner, 30, &Event::Cancel { peer: BOB.into() });
    for v in [BOB, PAIR] {
        assert_eq!(state_of(&b, v), RState::Cancelled, "{v}");
        assert!(!accepted_set(&b).contains(v), "{v}");
    }
}

/// Mallory is declined at node time 1 000 under a 10 000 cooldown.
fn declined_mallory() -> Book {
    let (b, _) = step(
        &book(Mode::OwnerApproved),
        Actor::Owner,
        500,
        &recv(MALLORY, None),
    );
    let (b, r) = step(
        &b,
        Actor::Owner,
        1_000,
        &Event::Decline {
            peer: MALLORY.into(),
        },
    );
    assert_eq!(applied(&r), RState::Declined);
    b
}

// @tg: verifies:: [[openspec:relationships#Declined peers wait out a cooldown#Retry inside the cooldown]]
#[test]
fn retry_inside_the_cooldown() {
    let b = declined_mallory();
    let (after, r) = step(&b, Actor::Owner, 5_000, &recv(MALLORY, None));
    assert_eq!(ignored(&r), "relationship-cooldown");
    assert_eq!(state_of(&after, MALLORY), RState::Declined);
}

// @tg: verifies:: [[openspec:relationships#Declined peers wait out a cooldown#Retry at the boundary]]
#[test]
fn retry_at_the_boundary() {
    let b = declined_mallory();
    // a millisecond before the boundary the cooldown still holds
    let (_, r) = step(&b, Actor::Owner, 10_999, &recv(MALLORY, None));
    assert_eq!(ignored(&r), "relationship-cooldown");
    // at 11 000 the request is handled under the mode: ownerApproved queues it
    let (after, r) = step(&b, Actor::Owner, 11_000, &recv(MALLORY, None));
    assert_eq!(applied(&r), RState::Pending);
    assert_eq!(state_of(&after, MALLORY), RState::Pending);
}

// @tg: verifies:: [[openspec:relationships#Blocked VIDs never reach accepted#Block an accepted peer]]
#[test]
fn block_an_accepted_peer() {
    let b = with_accepted(&book(Mode::Auto), EVE, 10);
    assert!(admitted_as_related(&b, EVE));
    let (b, r) = step(&b, Actor::Owner, 700, &Event::Block { peer: EVE.into() });
    assert_eq!(applied(&r), RState::Cancelled);
    assert_eq!(entry_of(&b, EVE).since, 700);
    // her next message meets admission without a relationship: `relationship-required`
    assert!(!admitted_as_related(&b, EVE));
}

// @tg: verifies:: [[openspec:relationships#Blocked VIDs never reach accepted#Blocked VID requests under auto mode]]
#[test]
fn blocked_vid_requests_under_auto_mode() {
    let (before, _) = step(
        &book(Mode::Auto),
        Actor::Owner,
        10,
        &Event::Block { peer: EVE.into() },
    );
    let e = recv(EVE, None);
    let (after, r) = step(&before, Actor::Owner, 20, &e);
    assert_eq!(ignored(&r), "relationship-blocked");
    assert_eq!(after, before);
    assert!(effects(&before, &e, &r).is_empty(), "no accept is sent");
}

// @tg: verifies:: [[openspec:relationships#Blocked VIDs never reach accepted#Unblock does not restore]]
#[test]
fn unblock_does_not_restore() {
    let b = with_accepted(&book(Mode::Auto), EVE, 10);
    let (b, _) = step(&b, Actor::Owner, 700, &Event::Block { peer: EVE.into() });
    let (b, _) = step(&b, Actor::Owner, 800, &Event::Unblock { peer: EVE.into() });
    assert_eq!(state_of(&b, EVE), RState::Cancelled);
    assert!(!admitted_as_related(&b, EVE));
    // a new handshake brings her back
    let (b, r) = step(&b, Actor::Owner, 900, &recv(EVE, None));
    assert_eq!(applied(&r), RState::Accepted);
    assert!(admitted_as_related(&b, EVE));
}
