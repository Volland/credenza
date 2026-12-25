//! The book in the owner file and the TSP mapping (m2-relay-relationships task 5.1).
#![cfg(not(target_family = "wasm"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use cz_model::relationship::{Actor, Book, Event, Mode, RState, Receipt, Result as StepResult};
use cz_relationship::machine::{new_book, state_of, step};
use cz_relationship::store::{history, load, record};
use cz_relationship::tsp::{Control, Effect, control_of, effects, event};
use cz_store::{OpenMode, OwnerStore, StoreHost};
use cz_store_native::NativeHost;
use tsp_sdk::definitions::{
    ReceivedRelationshipDelivery, ReceivedRelationshipForm, ReceivedTspMessage,
};

const OWNER: &str = "did:webvh:owner.example";
const BOB: &str = "did:web:bob.example";
const CAROL: &str = "did:web:carol.example";
const PAIR: &str = "did:peer:2.Bob-pairwise";

fn open(dir: &tempfile::TempDir) -> OwnerStore {
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    OwnerStore::open(host, OWNER, OpenMode::Create).unwrap()
}

fn book(mode: Mode) -> Book {
    new_book(OWNER, mode, false, 10_000)
}

/// Step and record, as a host does.
fn act(store: &OwnerStore, b: &Book, h: Actor, t: u64, e: Event) -> (Book, Receipt) {
    let (after, r) = step(b, h, t, &e);
    record(store, h, &e, b, &after, &r).unwrap();
    (after, r)
}

fn ap(t: u64, s: RState) -> Receipt {
    Receipt {
        peer: BOB.into(),
        at: t,
        result: StepResult::Applied { s },
    }
}

// @tg: verifies:: [[openspec:relationships#Every relationship event is recorded at node time#History of a relationship]]
#[test]
fn history_of_a_relationship() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let mut b = book(Mode::Auto);
    for (t, e) in [
        (100, Event::Request { peer: BOB.into() }),
        (
            140,
            Event::RecvAccept {
                peer: BOB.into(),
                auth_ok: true,
            },
        ),
        (
            500,
            Event::RecvCancel {
                peer: BOB.into(),
                auth_ok: true,
            },
        ),
        (900, Event::Request { peer: BOB.into() }),
    ] {
        b = act(&store, &b, Actor::Owner, t, e).0;
    }
    assert_eq!(
        history(&store, BOB).unwrap(),
        [
            ap(100, RState::Requested),
            ap(140, RState::Accepted),
            ap(500, RState::Cancelled),
            ap(900, RState::Requested)
        ]
    );
    assert_eq!(load(&store, OWNER, Mode::Auto, false, 10_000).unwrap(), b);
}

// @tg: verifies:: [[openspec:relationships#Every relationship event is recorded at node time#Ignored events are recorded too]]
#[test]
fn ignored_events_are_recorded_and_duplicates_get_their_own_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let b = book(Mode::OwnerApproved);
    let req = Event::RecvRequest {
        peer: BOB.into(),
        auth_ok: true,
        vp_ok: None,
        outer: None,
    };
    let (b, _) = act(&store, &b, Actor::Owner, 50, req.clone());
    let (b, r) = act(&store, &b, Actor::Owner, 50, req);
    assert_eq!(
        r.result,
        StepResult::Ignored {
            rule: "relationship-duplicate".into()
        }
    );
    let (_, r) = act(
        &store,
        &b,
        Actor::Owner,
        60,
        Event::RecvAccept {
            peer: BOB.into(),
            auth_ok: false,
        },
    );
    assert_eq!(
        r.result,
        StepResult::Ignored {
            rule: "relationship-unauthenticated".into()
        }
    );
    let h = history(&store, BOB).unwrap();
    assert_eq!(h.len(), 3);
    assert_eq!(h[2].at, 60);
}

#[test]
fn block_list_and_nested_entries_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let mut b = book(Mode::Auto);
    for (t, e) in [
        (
            10,
            Event::RecvRequest {
                peer: BOB.into(),
                auth_ok: true,
                vp_ok: None,
                outer: None,
            },
        ),
        (
            20,
            Event::RecvRequest {
                peer: PAIR.into(),
                auth_ok: true,
                vp_ok: None,
                outer: Some(BOB.into()),
            },
        ),
        (30, Event::Block { peer: CAROL.into() }),
        (40, Event::Block { peer: BOB.into() }),
    ] {
        b = act(&store, &b, Actor::Owner, t, e).0;
    }
    assert_eq!(state_of(&b, PAIR), RState::Cancelled);
    let loaded = load(&store, OWNER, Mode::Auto, false, 10_000).unwrap();
    assert_eq!(loaded.blocked, [BOB, CAROL]);
    let mut want = b.entries.clone();
    want.sort_by(|x, y| x.0.cmp(&y.0));
    let mut got = loaded.entries.clone();
    got.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(got, want);
    let b2 = act(
        &store,
        &b,
        Actor::Owner,
        50,
        Event::Unblock { peer: BOB.into() },
    )
    .0;
    assert_eq!(
        load(&store, OWNER, Mode::Auto, false, 10_000)
            .unwrap()
            .blocked,
        b2.blocked
    );
}

fn req_msg(sender: &str, delivery: ReceivedRelationshipDelivery) -> ReceivedTspMessage<Vec<u8>> {
    ReceivedTspMessage::RequestRelationship {
        sender: sender.into(),
        receiver: OWNER.into(),
        thread_id: [1; 32],
        form: ReceivedRelationshipForm::Direct,
        delivery,
    }
}

#[test]
fn control_messages_map_to_events() {
    let b = book(Mode::Auto);
    let none = |_: &[u8; 32]| None;
    assert_eq!(
        control_of(
            &req_msg(BOB, ReceivedRelationshipDelivery::Direct),
            &b,
            none
        ),
        Some(Control::Request {
            peer: BOB.into(),
            outer: None
        })
    );
    let nested = req_msg(
        BOB,
        ReceivedRelationshipDelivery::Nested {
            nested_vid: PAIR.into(),
        },
    );
    assert_eq!(
        control_of(&nested, &b, none).map(|c| event(c, true, None)),
        Some(Event::RecvRequest {
            peer: PAIR.into(),
            auth_ok: true,
            vp_ok: None,
            outer: Some(BOB.into())
        })
    );
    let parallel: ReceivedTspMessage<Vec<u8>> = ReceivedTspMessage::RequestRelationship {
        sender: BOB.into(),
        receiver: OWNER.into(),
        thread_id: [1; 32],
        form: ReceivedRelationshipForm::Parallel {
            new_vid: PAIR.into(),
            sig_new_vid: vec![],
        },
        delivery: ReceivedRelationshipDelivery::Direct,
    };
    assert_eq!(control_of(&parallel, &b, none), None);
}

// @tg: verifies:: [[openspec:relationships#An event moves only its own peer#Accept from the wrong VID]]
#[test]
fn a_cancel_moves_only_the_sender_or_its_nested_vids() {
    let mut b = book(Mode::Auto);
    for (t, e) in [
        (
            10,
            Event::RecvRequest {
                peer: BOB.into(),
                auth_ok: true,
                vp_ok: None,
                outer: None,
            },
        ),
        (
            11,
            Event::RecvRequest {
                peer: CAROL.into(),
                auth_ok: true,
                vp_ok: None,
                outer: None,
            },
        ),
        (
            12,
            Event::RecvRequest {
                peer: PAIR.into(),
                auth_ok: true,
                vp_ok: None,
                outer: Some(BOB.into()),
            },
        ),
    ] {
        b = step(&b, Actor::Owner, t, &e).0;
    }
    let cancel = |sender: &str| ReceivedTspMessage::<Vec<u8>>::CancelRelationship {
        sender: sender.into(),
        receiver: OWNER.into(),
        thread_id: [7; 32],
        reply_expected: true,
    };
    // Carol names Bob's pairwise thread: only Carol's own relationship is the cancel's peer.
    assert_eq!(
        control_of(&cancel(CAROL), &b, |_| Some(PAIR.into())),
        Some(Control::Cancel { peer: CAROL.into() })
    );
    // Bob names his own pairwise thread: the pairwise VID is cancelled.
    assert_eq!(
        control_of(&cancel(BOB), &b, |_| Some(PAIR.into())),
        Some(Control::Cancel { peer: PAIR.into() })
    );
}

// @tg: verifies:: [[openspec:relationships#Duplicate control messages are idempotent#Retransmitted request]]
#[test]
fn effects_come_from_applied_receipts_only() {
    let b = book(Mode::Auto);
    let req = Event::RecvRequest {
        peer: BOB.into(),
        auth_ok: true,
        vp_ok: None,
        outer: None,
    };
    let (b1, r1) = step(&b, Actor::Owner, 10, &req);
    assert_eq!(
        effects(&b, &req, &r1),
        [Effect::SendAccept {
            peer: BOB.into(),
            outer: None
        }]
    );
    let (_, r2) = step(&b1, Actor::Owner, 10, &req);
    assert!(effects(&b1, &req, &r2).is_empty());

    let q = book(Mode::OwnerApproved);
    let (q1, r) = step(&q, Actor::Owner, 10, &req);
    assert_eq!(
        effects(&q, &req, &r),
        [Effect::NotifyOwner { peer: BOB.into() }]
    );
    let approve = Event::Approve {
        peer: BOB.into(),
        by: Actor::Owner,
    };
    let (q2, r) = step(&q1, Actor::Owner, 20, &approve);
    assert_eq!(
        effects(&q1, &approve, &r),
        [Effect::SendAccept {
            peer: BOB.into(),
            outer: None
        }]
    );
    let cancel = Event::Cancel { peer: BOB.into() };
    let (_, r) = step(&q2, Actor::Owner, 30, &cancel);
    assert_eq!(
        effects(&q2, &cancel, &r),
        [Effect::SendCancel { peer: BOB.into() }]
    );

    // D14: a refused vpGated request notifies no one.
    let g = book(Mode::VpGated {
        pred: "over-18".into(),
    });
    let (_, r) = step(&g, Actor::Owner, 10, &req);
    assert!(effects(&g, &req, &r).is_empty());
}
