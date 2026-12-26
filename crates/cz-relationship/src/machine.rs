//! The relationship machine, refining `Credenza.Relationship.step` (`lean/src/Credenza/Relationship/
//! Step.lean`) definition by definition, with the same names: list order, first-match lookup and the
//! order of the checks as in Lean. Pure: no I/O, no clock. The differential oracle's
//! `relationship-*` kinds check agreement.

use alloc::string::ToString;
use alloc::vec::Vec;
use alloc::{collections::BTreeSet, vec};

pub use cz_model::relationship::{
    Actor, Book, Entry, Event, Mode, RState, Receipt, Result as StepResult,
};
use cz_model::{State, Time, Vid};

/// The peer an event concerns.
pub fn peer_of(e: &Event) -> &Vid {
    match e {
        Event::Request { peer }
        | Event::RecvRequest { peer, .. }
        | Event::RecvAccept { peer, .. }
        | Event::Approve { peer, .. }
        | Event::Decline { peer }
        | Event::RecvCancel { peer, .. }
        | Event::Cancel { peer }
        | Event::Block { peer }
        | Event::Unblock { peer } => peer,
    }
}

/// `Some(auth_ok)` for control messages from the peer, `None` for local events.
pub fn auth_of(e: &Event) -> Option<bool> {
    match e {
        Event::RecvRequest { auth_ok, .. }
        | Event::RecvAccept { auth_ok, .. }
        | Event::RecvCancel { auth_ok, .. } => Some(*auth_ok),
        _ => None,
    }
}

/// The entry of a peer with no entry.
pub fn empty_entry() -> Entry {
    Entry {
        state: RState::None,
        since: 0,
        declined_at: None,
        outer: None,
    }
}

/// The first entry for `v`.
pub fn lookup<'a>(v: &str, entries: &'a [(Vid, Entry)]) -> Option<&'a Entry> {
    entries.iter().find(|(k, _)| k == v).map(|(_, e)| e)
}

pub fn entry_of(b: &Book, v: &str) -> Entry {
    lookup(v, &b.entries).cloned().unwrap_or_else(empty_entry)
}

/// `None` when the peer has no entry.
pub fn state_of(b: &Book, v: &str) -> RState {
    lookup(v, &b.entries).map_or(RState::None, |e| e.state)
}

/// A live relationship: one a cancel or a block ends.
pub fn live(s: RState) -> bool {
    matches!(s, RState::Requested | RState::Pending | RState::Accepted)
}

/// The peers whose entry names `v` as outer VID.
pub fn nested_under(b: &Book, v: &str) -> Vec<Vid> {
    b.entries
        .iter()
        .map(|(w, _)| w)
        .filter(|w| entry_of(b, w).outer.as_deref() == Some(v))
        .cloned()
        .collect()
}

/// The peers whose state is `accepted`, in entry order.
pub fn accepted(b: &Book) -> Vec<Vid> {
    b.entries
        .iter()
        .map(|(v, _)| v)
        .filter(|v| state_of(b, v) == RState::Accepted)
        .cloned()
        .collect()
}

/// [`accepted`] as a set.
pub fn accepted_set(b: &Book) -> BTreeSet<Vid> {
    accepted(b).into_iter().collect()
}

/// The admission state for a book (refinement into M0 `decide`).
// @tg: implements:: [[openspec:relationships#Accepted peers are exactly the admission relationships]]
pub fn with_relationships(s: &State, b: &Book) -> State {
    State {
        relationships: accepted(b),
        ..s.clone()
    }
}

/// Replace the entry of `p`.
pub fn put(b: &Book, p: &str, e: Entry) -> Book {
    let mut entries = vec![(p.to_string(), e)];
    entries.extend(b.entries.iter().filter(|x| x.0 != p).cloned());
    Book {
        entries,
        ..b.clone()
    }
}

/// A fresh entry entered at node time `t`.
pub fn entry(s: RState, t: Time, outer: Option<Vid>) -> Entry {
    Entry {
        state: s,
        since: t,
        declined_at: None,
        outer,
    }
}

/// A declined peer's cooldown is over at node time `t` (D12). `d + cooldown` past `u64::MAX` is
/// later than every node time.
// @tg: implements:: [[openspec:relationships#Declined peers wait out a cooldown]]
pub fn past_cooldown(b: &Book, e: &Entry, t: Time) -> bool {
    match e.declined_at {
        None => true,
        Some(d) => d.checked_add(b.cooldown).is_some_and(|end| end <= t),
    }
}

/// The acceptance mode admits a first inbound request on host `h` (D11).
pub fn mode_admits(b: &Book, h: Actor, vp: Option<bool>) -> bool {
    let by_mode = match b.mode {
        Mode::Auto => true,
        Mode::VpGated { .. } => vp == Some(true),
        Mode::OwnerApproved => false,
    };
    by_mode && (h == Actor::Owner || b.node_may_accept)
}

/// A cancel of `p` ends `w`: `p` itself or a peer nested under it, while live.
// @tg: implements:: [[openspec:relationships#An event moves only its own peer]] {note: "a cancel reaches only the peer and its nested VIDs"}
pub fn cancels(b: &Book, p: &str, w: &str) -> bool {
    (w == p || entry_of(b, w).outer.as_deref() == Some(p)) && live(state_of(b, w))
}

/// Cancel `p` and every peer nested under it at node time `t`.
// @tg: implements:: [[decisions-relay#Cancels cascade whatever the outer peer's state]]
pub fn cancel_all(b: &Book, p: &str, t: Time) -> Book {
    let entries = b
        .entries
        .iter()
        .map(|x| {
            if cancels(b, p, &x.0) {
                let e = Entry {
                    state: RState::Cancelled,
                    since: t,
                    ..entry_of(b, &x.0)
                };
                (x.0.clone(), e)
            } else {
                x.clone()
            }
        })
        .collect();
    Book {
        entries,
        ..b.clone()
    }
}

/// What an event does: a new book, or the rule that leaves the book unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Move {
    Write(Book),
    Ignore(&'static str),
}

/// A first inbound request: no relationship, a cancelled one, or a decline past its cooldown.
/// Under `vpGated` a missing or failing presentation is ignored, not queued.
// @tg: implements:: [[openspec:relationships#VP-gated acceptance requires a verified presentation]]
pub fn fresh(b: &Book, h: Actor, t: Time, p: &str, vp: Option<bool>) -> Move {
    match (&b.mode, vp) {
        (Mode::VpGated { .. }, None) => Move::Ignore("relationship-vp-required"),
        (Mode::VpGated { .. }, Some(false)) => Move::Ignore("relationship-vp-invalid"),
        _ => {
            let s = if mode_admits(b, h, vp) {
                RState::Accepted
            } else {
                RState::Pending
            };
            Move::Write(put(b, p, entry(s, t, None)))
        }
    }
}

fn blocked(b: &Book, p: &str) -> bool {
    b.blocked.iter().any(|w| w == p)
}

/// The transition table, for an event from a peer other than the owner that passed
/// authentication.
// @tg: implements:: [[decisions-relay#Unlisted table cells are ignored with a named rule]]
// @tg: implements:: [[openspec:relationships#Relationship state is a closed machine per peer]]
// @tg: implements:: [[openspec:relationships#Duplicate control messages are idempotent]]
// @tg: implements:: [[openspec:relationships#Nested relationships require an accepted outer relationship]]
pub fn apply(b: &Book, h: Actor, t: Time, e: &Event) -> Move {
    match e {
        Event::Request { peer: p } => {
            if blocked(b, p) {
                return Move::Ignore("relationship-blocked");
            }
            match state_of(b, p) {
                RState::None | RState::Cancelled => {
                    Move::Write(put(b, p, entry(RState::Requested, t, None)))
                }
                RState::Declined => {
                    if past_cooldown(b, &entry_of(b, p), t) {
                        Move::Write(put(b, p, entry(RState::Requested, t, None)))
                    } else {
                        Move::Ignore("relationship-cooldown")
                    }
                }
                _ => Move::Ignore("relationship-duplicate"),
            }
        }
        Event::RecvRequest {
            peer: p,
            vp_ok,
            outer: None,
            ..
        } => {
            if blocked(b, p) {
                return Move::Ignore("relationship-blocked");
            }
            match state_of(b, p) {
                RState::None | RState::Cancelled => fresh(b, h, t, p, *vp_ok),
                RState::Declined => {
                    if past_cooldown(b, &entry_of(b, p), t) {
                        fresh(b, h, t, p, *vp_ok)
                    } else {
                        Move::Ignore("relationship-cooldown")
                    }
                }
                RState::Requested => Move::Write(put(b, p, entry(RState::Accepted, t, None))),
                _ => Move::Ignore("relationship-duplicate"),
            }
        }
        Event::RecvRequest {
            peer: p,
            outer: Some(o),
            ..
        } => {
            if blocked(b, p) {
                return Move::Ignore("relationship-blocked");
            }
            match state_of(b, p) {
                RState::None | RState::Cancelled => {
                    if state_of(b, o) == RState::Accepted && entry_of(b, o).outer.is_none() {
                        Move::Write(put(b, p, entry(RState::Accepted, t, Some(o.clone()))))
                    } else {
                        Move::Ignore("relationship-outer-required")
                    }
                }
                _ => Move::Ignore("relationship-duplicate"),
            }
        }
        Event::RecvAccept { peer: p, .. } => {
            if blocked(b, p) {
                return Move::Ignore("relationship-blocked");
            }
            match state_of(b, p) {
                RState::Requested => Move::Write(put(b, p, entry(RState::Accepted, t, None))),
                RState::Accepted => Move::Ignore("relationship-duplicate"),
                _ => Move::Ignore("relationship-no-request"),
            }
        }
        Event::Approve { peer: p, by } => {
            if blocked(b, p) {
                Move::Ignore("relationship-blocked")
            } else if state_of(b, p) != RState::Pending {
                Move::Ignore("relationship-not-pending")
            } else if *by == Actor::Owner || (b.node_may_accept && b.mode != Mode::OwnerApproved) {
                Move::Write(put(b, p, entry(RState::Accepted, t, None)))
            } else {
                Move::Ignore("relationship-node-not-delegated")
            }
        }
        Event::Decline { peer: p } => {
            if state_of(b, p) == RState::Pending {
                let e = Entry {
                    declined_at: Some(t),
                    ..entry(RState::Declined, t, None)
                };
                Move::Write(put(b, p, e))
            } else {
                Move::Ignore("relationship-not-pending")
            }
        }
        Event::RecvCancel { peer: p, .. } | Event::Cancel { peer: p } => {
            let b2 = cancel_all(b, p, t);
            if b2 == *b {
                Move::Ignore("relationship-duplicate")
            } else {
                Move::Write(b2)
            }
        }
        Event::Block { peer: p } => {
            let mut b2 = cancel_all(b, p, t);
            if !blocked(&b2, p) {
                b2.blocked.push(p.clone());
            }
            Move::Write(b2)
        }
        Event::Unblock { peer: p } => Move::Write(Book {
            blocked: b.blocked.iter().filter(|w| *w != p).cloned().collect(),
            ..b.clone()
        }),
    }
}

/// One event on host `h` at node time `t`: the new book and its receipt.
// @tg: implements:: [[openspec:relationships#Relationship state is a closed machine per peer]] {note: "self and unauthenticated events are ignored first"}
// @tg: implements:: [[openspec:relationships#An event moves only its own peer]]
pub fn step(b: &Book, h: Actor, t: Time, e: &Event) -> (Book, Receipt) {
    let p = peer_of(e).clone();
    let ignored = |rule: &str, p: Vid| {
        (
            b.clone(),
            Receipt {
                peer: p,
                at: t,
                result: StepResult::Ignored {
                    rule: rule.to_string(),
                },
            },
        )
    };
    if p == b.owner {
        return ignored("relationship-self", p);
    }
    if auth_of(e) == Some(false) {
        return ignored("relationship-unauthenticated", p);
    }
    match apply(b, h, t, e) {
        Move::Write(b2) => {
            let s = state_of(&b2, &p);
            (
                b2,
                Receipt {
                    peer: p,
                    at: t,
                    result: StepResult::Applied { s },
                },
            )
        }
        Move::Ignore(rule) => ignored(rule, p),
    }
}

/// Events in order, one receipt each.
pub fn run(b: &Book, h: Actor, es: &[(Time, Event)]) -> (Book, Vec<Receipt>) {
    let mut cur = b.clone();
    let mut receipts = Vec::with_capacity(es.len());
    for (t, e) in es {
        let (next, r) = step(&cur, h, *t, e);
        cur = next;
        receipts.push(r);
    }
    (cur, receipts)
}

/// The rule of an ignored receipt.
pub fn rule_of(r: &Receipt) -> Option<&str> {
    match &r.result {
        StepResult::Ignored { rule } => Some(rule),
        StepResult::Applied { .. } => None,
    }
}

/// A string name for a state (the JSON form).
pub fn state_name(s: RState) -> &'static str {
    match s {
        RState::None => "none",
        RState::Requested => "requested",
        RState::Pending => "pending",
        RState::Accepted => "accepted",
        RState::Declined => "declined",
        RState::Cancelled => "cancelled",
    }
}

/// The state named by [`state_name`].
pub fn state_from_name(s: &str) -> Option<RState> {
    Some(match s {
        "none" => RState::None,
        "requested" => RState::Requested,
        "pending" => RState::Pending,
        "accepted" => RState::Accepted,
        "declined" => RState::Declined,
        "cancelled" => RState::Cancelled,
        _ => return None,
    })
}

/// A book with no entries and no blocks, under the given settings.
pub fn new_book(owner: &str, mode: Mode, node_may_accept: bool, cooldown: Time) -> Book {
    Book {
        owner: owner.to_string(),
        entries: Vec::new(),
        blocked: Vec::new(),
        mode,
        node_may_accept,
        cooldown,
    }
}
