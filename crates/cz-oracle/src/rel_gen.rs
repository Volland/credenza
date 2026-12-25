//! Generators of the relationship kinds (m2-relay-relationships design "Capability model" Oracle):
//! four peers plus two pairwise VIDs nested under two of them, every mode, both hosts, `authOk` and
//! `vpOk` both ways, and node times chosen around `declinedAt + cooldown`.
//!
//! The draws are biased so that every row of the transition table occurs often: accepted peers
//! are frequent, a nested request names its pairwise VID's home peer as outer, and node times
//! land on the cooldown boundary and its neighbours.

use crate::generate::OWNER;
use cz_model::relationship::{Actor, Book, Entry, Event, Mode, RState};
use cz_model::{
    Action, ActionRule, CaseBody, Custody, Message, Protocol, State, Time, TypeRule, Vid, Who,
};
use cz_relationship::machine::{entry_of, peer_of};
use proptest::prelude::*;
use proptest::strategy::BoxedStrategy;

pub const BOB: &str = "did:web:bob.example";
pub const CAROL: &str = "did:web:carol.example";
pub const DAVE: &str = "did:web:dave.example";
pub const EVE: &str = "did:web:eve.example";
pub const PAIR_P: &str = "did:peer:2.Bob-pairwise";
pub const PAIR_Q: &str = "did:peer:2.Carol-pairwise";

/// The peers, the two pairwise VIDs last.
pub const PEERS: [&str; 6] = [BOB, CAROL, DAVE, EVE, PAIR_P, PAIR_Q];

/// The peer a pairwise VID is nested under.
pub fn home(v: &str) -> Option<&'static str> {
    match v {
        PAIR_P => Some(BOB),
        PAIR_Q => Some(CAROL),
        _ => None,
    }
}

fn s(v: &str) -> Vid {
    v.to_string()
}

fn rstate() -> BoxedStrategy<RState> {
    prop_oneof![
        3 => Just(RState::Accepted),
        1 => Just(RState::None),
        1 => Just(RState::Requested),
        2 => Just(RState::Pending),
        2 => Just(RState::Declined),
        2 => Just(RState::Cancelled),
    ]
    .boxed()
}

fn mode() -> BoxedStrategy<Mode> {
    prop_oneof![
        Just(Mode::Auto),
        Just(Mode::VpGated { pred: s("over-18") }),
        Just(Mode::OwnerApproved),
    ]
    .boxed()
}

fn actor() -> BoxedStrategy<Actor> {
    prop_oneof![Just(Actor::Owner), Just(Actor::Node)].boxed()
}

type EntrySpec = Option<(RState, Time, Time, u8)>;

fn entry_spec() -> BoxedStrategy<EntrySpec> {
    prop::option::weighted(0.75, (rstate(), 0u64..300, 0u64..300, any::<u8>())).boxed()
}

/// A book over [`PEERS`]: each peer has an entry three times in four; a declined entry records its
/// decline; a pairwise VID's entry is usually nested under its home peer.
pub fn book() -> BoxedStrategy<Book> {
    (
        prop::collection::vec(entry_spec(), PEERS.len()),
        prop::collection::vec(prop::bool::weighted(0.1), PEERS.len()),
        mode(),
        any::<bool>(),
        prop_oneof![Just(0u64), Just(100), Just(1000)],
    )
        .prop_map(|(specs, blocks, mode, node_may_accept, cooldown)| {
            let mut entries = Vec::new();
            for (peer, spec) in PEERS.iter().zip(specs) {
                let Some((state, since, d, o)) = spec else {
                    continue;
                };
                let outer = home(peer).and_then(|h| match o % 5 {
                    0 => None,
                    1 => Some(s(if h == BOB { CAROL } else { BOB })),
                    _ => Some(s(h)),
                });
                let declined_at = (state == RState::Declined).then_some(d.min(since));
                entries.push((
                    s(peer),
                    Entry {
                        state,
                        since,
                        declined_at,
                        outer,
                    },
                ));
            }
            let blocked = PEERS
                .iter()
                .zip(blocks)
                .filter(|(_, b)| *b)
                .map(|(p, _)| s(p))
                .collect();
            Book {
                owner: s(OWNER),
                entries,
                blocked,
                mode,
                node_may_accept,
                cooldown,
            }
        })
        .boxed()
}

/// Which peer an event names: the owner once in twenty draws, else one of [`PEERS`].
fn peer() -> BoxedStrategy<Vid> {
    prop_oneof![
        1 => Just(s(OWNER)),
        19 => (0..PEERS.len()).prop_map(|i| s(PEERS.get(i).copied().unwrap_or(BOB))),
    ]
    .boxed()
}

/// An event: each constructor equally likely, a nested request among them.
pub fn event() -> BoxedStrategy<Event> {
    let auth = || prop::bool::weighted(0.85);
    let vp = prop_oneof![Just(None), Just(Some(false)), Just(Some(true))];
    let nested = (
        prop::bool::weighted(0.8),
        prop::bool::weighted(0.8),
        peer(),
        peer(),
        auth(),
    )
        .prop_map(|(pair, at_home, p, o, auth_ok)| {
            let peer = if pair {
                s(if p.len() % 2 == 0 { PAIR_P } else { PAIR_Q })
            } else {
                p
            };
            let outer = match home(&peer) {
                Some(h) if at_home => s(h),
                _ => o,
            };
            Event::RecvRequest {
                peer,
                auth_ok,
                vp_ok: None,
                outer: Some(outer),
            }
        });
    prop_oneof![
        peer().prop_map(|peer| Event::Request { peer }),
        (peer(), auth(), vp).prop_map(|(peer, auth_ok, vp_ok)| Event::RecvRequest {
            peer,
            auth_ok,
            vp_ok,
            outer: None
        }),
        nested,
        (peer(), auth()).prop_map(|(peer, auth_ok)| Event::RecvAccept { peer, auth_ok }),
        (peer(), actor()).prop_map(|(peer, by)| Event::Approve { peer, by }),
        peer().prop_map(|peer| Event::Decline { peer }),
        (peer(), auth()).prop_map(|(peer, auth_ok)| Event::RecvCancel { peer, auth_ok }),
        peer().prop_map(|peer| Event::Cancel { peer }),
        peer().prop_map(|peer| Event::Block { peer }),
        peer().prop_map(|peer| Event::Unblock { peer }),
    ]
    .boxed()
}

/// A node time for `e` on `b`: when its peer is declined, three times in four on
/// `declinedAt + cooldown - 1`, `+ 0` or `+ 1`; else `raw`.
pub fn time_for(b: &Book, e: &Event, bias: u8, raw: Time) -> Time {
    match entry_of(b, peer_of(e)).declined_at {
        Some(d) => {
            let end = d.saturating_add(b.cooldown);
            match bias % 4 {
                0 => end.saturating_sub(1),
                1 => end,
                2 => end.saturating_add(1),
                _ => raw,
            }
        }
        None => raw,
    }
}

/// `relationship-step` cases.
pub fn step_body() -> BoxedStrategy<CaseBody> {
    (book(), actor(), event(), any::<u8>(), 0u64..2000)
        .prop_map(|(book, host, event, bias, raw)| {
            let now = time_for(&book, &event, bias, raw);
            CaseBody::RelationshipStep {
                book,
                host,
                now,
                event,
            }
        })
        .boxed()
}

/// `relationship-trace` cases: up to eight events at non-decreasing node times.
pub fn trace_body() -> BoxedStrategy<CaseBody> {
    (
        book(),
        actor(),
        prop::collection::vec((event(), 0u64..400, any::<u8>()), 1..=8),
    )
        .prop_map(|(book, host, specs)| {
            let mut t = 0;
            let mut events = Vec::new();
            for (e, gap, bias) in specs {
                let cand = time_for(&book, &e, bias, t + gap);
                t = cand.max(t);
                events.push((t, e));
            }
            CaseBody::RelationshipTrace { book, host, events }
        })
        .boxed()
}

/// [`trace_body`]'s trace with every event delivered twice, as a retransmitting carrier would.
pub fn duplicated(b: CaseBody) -> CaseBody {
    match b {
        CaseBody::RelationshipTrace { book, host, events } => CaseBody::RelationshipTrace {
            book,
            host,
            events: events.into_iter().flat_map(|x| [x.clone(), x]).collect(),
        },
        other => other,
    }
}

/// The admission world: an `inbox` path anyone with a relationship may create on.
pub fn admission_state() -> State {
    State {
        owner: s(OWNER),
        protocols: vec![Protocol {
            hash: s("urn:protocol:inbox"),
            rules: vec![TypeRule {
                path: vec![s("inbox")],
                custody: Custody::Node,
                actions: vec![ActionRule {
                    who: Who::Anyone,
                    can: vec![Action::Create],
                }],
            }],
        }],
        grants: vec![],
        revoked: vec![],
        records: vec![],
        relationships: vec![],
        facts: vec![],
        max_depth: 4,
    }
}

/// `relationship-admission` cases: a generated book and a `create` from one of the peers or the
/// owner.
pub fn admission_body() -> BoxedStrategy<CaseBody> {
    (book(), peer(), 0u64..2000, prop::bool::weighted(0.9))
        .prop_map(
            |(book, sender, at, author_sig_ok)| CaseBody::RelationshipAdmission {
                book,
                state: admission_state(),
                policy: vec![],
                message: Message {
                    author: sender.clone(),
                    sender,
                    sealed_to: Custody::Node,
                    protocol: s("urn:protocol:inbox"),
                    path: vec![s("inbox")],
                    action: Action::Create,
                    recipient: None,
                    parent: None,
                    grant: None,
                    at,
                    author_sig_ok,
                },
            },
        )
        .boxed()
}
