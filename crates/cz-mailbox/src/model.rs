//! The mailbox operations, refining `Credenza.Mailbox` (`lean/src/Credenza/Mailbox/Apply.lean` and
//! `Tick.lean`) definition by definition, with the same names: list order, first-match lookup and the
//! order of the checks as in Lean. Pure: no I/O, no clock.
//!
//! Lean's `Nat` is unbounded; the sums `t + min d maxLease` and `addedAt + unfetchedTtl` saturate at
//! `u64::MAX` here, which no node time reaches.

use alloc::format;
use alloc::vec::Vec;

use cz_authz::chain::{resolve, revoked_by};
use cz_authz::visible;
use cz_model::mailbox::{
    AckTarget, Arrival, Entry, Kind, Lease, MailBox, Op, PullFilter, Refusal, Reply, Retention,
};
use cz_model::{Action, Grant, Hash, Host, Outcome, Stage, State, Time, Vid};

/// `mayPull`: the owner sees every entry; a grantee sees a non-opaque entry its grant makes
/// visible (D3).
pub fn may_pull(s: &State, b: &MailBox, who: &str, g: Option<&Grant>, e: &Entry, t: Time) -> bool {
    who == b.owner
        || match g {
            Some(g) => g.grantee == who && !e.is_opaque && visible(s, g, &e.record, t),
            None => false,
        }
}

/// `hasProcess`: the grant's leaf scope lists `process`.
pub fn has_process(g: Option<&Grant>) -> bool {
    match g {
        Some(g) => g.scope.actions.contains(&Action::Process),
        None => false,
    }
}

/// `mayAck`: ack and claim also need `process` (D3).
pub fn may_ack(s: &State, b: &MailBox, who: &str, g: Option<&Grant>, e: &Entry, t: Time) -> bool {
    who == b.owner || (may_pull(s, b, who, g, e, t) && has_process(g))
}

/// `filterMatches` (D5).
pub fn filter_matches(f: &PullFilter, e: &Entry) -> bool {
    f.protocol.as_ref().is_none_or(|p| *p == e.record.protocol)
        && f.sender.as_ref().is_none_or(|v| *v == e.sender)
}

/// `chainRevoked`: some link of `gid`'s chain was revoked at or before node time `t`.
pub fn chain_revoked(s: &State, gid: &str, t: Time) -> bool {
    match resolve(s, gid) {
        Some(c) => c.iter().any(|g| revoked_by(s, &g.id, t)),
        None => false,
    }
}

/// `leaseLive`: a lease is live until it expires or its grant's chain is revoked (D8).
pub fn lease_live(s: &State, l: &Lease, t: Time) -> bool {
    t < l.expires
        && !match &l.grant {
            Some(gid) => chain_revoked(s, gid, t),
            None => false,
        }
}

/// `leasedByOther`.
pub fn leased_by_other(s: &State, b: &MailBox, who: &str, h: &str, t: Time) -> bool {
    b.leases
        .iter()
        .any(|l| l.hash == h && lease_live(s, l, t) && l.holder != who)
}

/// `hasReply`: some message entry replies to request `r`.
pub fn has_reply(b: &MailBox, r: &Entry) -> bool {
    b.entries
        .iter()
        .any(|e| e.kind == Kind::Message && e.record.parent.as_deref() == Some(r.hash.as_str()))
}

/// `timeoutHash`: the hash of the timeout entry of the request with hash `h`.
pub fn timeout_hash(h: &str) -> Hash {
    format!("timedOut:{h}")
}

/// `hasTimeout`: request `r` already has its timeout entry (or something holds that entry's hash).
pub fn has_timeout(b: &MailBox, r: &Entry) -> bool {
    let th = timeout_hash(&r.hash);
    b.entries.iter().any(|e| {
        matches!(&e.kind, Kind::TimedOut { request } if *request == r.hash) || e.hash == th
    })
}

/// `findEntry`.
pub fn find_entry<'a>(b: &'a MailBox, h: &str) -> Option<&'a Entry> {
    b.entries.iter().find(|e| e.hash == h)
}

/// `deadlinePassed`.
pub fn deadline_passed(r: &Entry, t: Time) -> bool {
    match r.deadline {
        Some(d) => d <= t,
        None => false,
    }
}

/// `ackEntry`: `acked`, and the payload is released for `until-ack` and opaque entries (D10).
pub fn ack_entry(e: &Entry) -> Entry {
    let mut e2 = e.clone();
    e2.acked = true;
    if e.retention == Retention::UntilAck || e.is_opaque {
        e2.blob = false;
    }
    e2
}

/// `withRefusal`.
pub fn with_refusal(
    b: &MailBox,
    tx: u64,
    t: Time,
    h: &str,
    st: Stage,
    r: &str,
) -> (MailBox, Reply) {
    let mut b2 = b.clone();
    b2.refused.push(Refusal {
        hash: h.into(),
        stage: st,
        rule: r.into(),
        at: t,
    });
    b2.last = tx;
    b2.last_at = t;
    (
        b2,
        Reply::Refused {
            stage: st,
            rule: r.into(),
        },
    )
}

/// `arrive.appendArrival`.
pub fn append_arrival(b: &MailBox, tx: u64, t: Time, a: &Arrival) -> (MailBox, Reply) {
    let mut record = a.record.clone();
    record.added_at = t;
    let e = Entry {
        seq: tx,
        hash: a.hash.clone(),
        kind: Kind::Message,
        sender: a.sender.clone(),
        record,
        custody: a.custody,
        is_opaque: b.host == Host::Relay && a.custody == cz_model::Custody::Owner,
        retention: a.retention.clone(),
        deadline: a.deadline,
        acked: false,
        blob: true,
    };
    let mut b2 = b.clone();
    b2.entries.push(e);
    b2.last = tx;
    b2.last_at = t;
    (b2, Reply::Appended { seq: tx })
}

/// `arrive`, in Lean's order: an existing hash, a sequence regression, a refused outcome, a reply
/// to nothing, a reply after its request's deadline, otherwise a new entry.
pub fn arrive(b: &MailBox, tx: u64, t: Time, a: &Arrival) -> (MailBox, Reply) {
    if let Some(e) = find_entry(b, &a.hash) {
        return (b.clone(), Reply::Existing { seq: e.seq });
    }
    if tx <= b.last || t < b.last_at {
        return (
            b.clone(),
            Reply::Error {
                rule: "sequence-regression".into(),
            },
        );
    }
    if let Outcome::Refused { stage, rule } = &a.outcome {
        return with_refusal(b, tx, t, &a.hash, *stage, rule);
    }
    match &a.reply_to {
        Some(h) => match find_entry(b, h) {
            None => with_refusal(b, tx, t, &a.hash, Stage::Admission, "reply-unknown-request"),
            Some(r) => {
                if deadline_passed(r, t) {
                    with_refusal(b, tx, t, &a.hash, Stage::Admission, "reply-after-timeout")
                } else {
                    append_arrival(b, tx, t, a)
                }
            }
        },
        None => append_arrival(b, tx, t, a),
    }
}

/// `pull`: the entries after the cursor that `mayPull` allows and the filter matches, at most `n`.
#[allow(clippy::too_many_arguments)]
pub fn pull(
    s: &State,
    b: &MailBox,
    who: &str,
    g: Option<&Grant>,
    c: u64,
    f: &PullFilter,
    n: u64,
    t: Time,
) -> (MailBox, Reply) {
    let es: Vec<Entry> = b
        .entries
        .iter()
        .filter(|e| e.seq > c && may_pull(s, b, who, g, e, t) && filter_matches(f, e))
        .take(usize::try_from(n).unwrap_or(usize::MAX))
        .cloned()
        .collect();
    (b.clone(), Reply::Entries { es })
}

/// `ackUpToPick`: `upTo n` acks exactly the entries at most `n` the acker may ack and nobody else
/// leases (D10).
pub fn ack_up_to_pick(
    s: &State,
    b: &MailBox,
    who: &str,
    g: Option<&Grant>,
    n: u64,
    t: Time,
    e: &Entry,
) -> bool {
    e.seq <= n && may_ack(s, b, who, g, e, t) && !leased_by_other(s, b, who, &e.hash, t) && !e.acked
}

/// `ackOneBox`: `b` with the entries of hash `h` acked.
pub fn ack_one_box(b: &MailBox, h: &str) -> MailBox {
    let mut b2 = b.clone();
    b2.entries = b
        .entries
        .iter()
        .map(|e| if e.hash == h { ack_entry(e) } else { e.clone() })
        .collect();
    b2
}

/// `ack`.
pub fn ack(
    s: &State,
    b: &MailBox,
    who: &str,
    g: Option<&Grant>,
    x: &AckTarget,
    t: Time,
) -> (MailBox, Reply) {
    match x {
        AckTarget::One { h } => match find_entry(b, h) {
            None => (
                b.clone(),
                Reply::Error {
                    rule: "not-found".into(),
                },
            ),
            Some(e) => {
                if !may_ack(s, b, who, g, e, t) {
                    (
                        b.clone(),
                        Reply::Error {
                            rule: "ack-not-permitted".into(),
                        },
                    )
                } else if who != b.owner && leased_by_other(s, b, who, h, t) {
                    (
                        b.clone(),
                        Reply::Error {
                            rule: "lease-held".into(),
                        },
                    )
                } else if e.acked {
                    (b.clone(), Reply::Acked { n: 0 })
                } else {
                    (ack_one_box(b, h), Reply::Acked { n: 1 })
                }
            }
        },
        AckTarget::UpTo { seq } => {
            let picks: Vec<bool> = b
                .entries
                .iter()
                .map(|e| ack_up_to_pick(s, b, who, g, *seq, t, e))
                .collect();
            let mut b2 = b.clone();
            b2.entries = b
                .entries
                .iter()
                .zip(&picks)
                .map(|(e, p)| if *p { ack_entry(e) } else { e.clone() })
                .collect();
            let n = picks.iter().filter(|p| **p).count();
            (
                b2,
                Reply::Acked {
                    n: u64::try_from(n).unwrap_or(u64::MAX),
                },
            )
        }
    }
}

/// `leaseGrant`: the grant a claim records (none for the owner).
pub fn lease_grant(b: &MailBox, who: &str, g: Option<&Grant>) -> Option<Hash> {
    if who == b.owner {
        None
    } else {
        g.map(|g| g.id.clone())
    }
}

/// `claim`, in Lean's order: not found, not permitted, a zero-length lease, held by another live
/// lease, otherwise the lease replaces any lease on the entry.
#[allow(clippy::too_many_arguments)]
pub fn claim(
    s: &State,
    b: &MailBox,
    who: &str,
    g: Option<&Grant>,
    h: &str,
    d: Time,
    t: Time,
) -> (MailBox, Reply) {
    let Some(e) = find_entry(b, h) else {
        return (
            b.clone(),
            Reply::Error {
                rule: "not-found".into(),
            },
        );
    };
    if !may_ack(s, b, who, g, e, t) {
        return (
            b.clone(),
            Reply::Error {
                rule: "ack-not-permitted".into(),
            },
        );
    }
    let dur = d.min(b.max_lease);
    if dur == 0 {
        return (
            b.clone(),
            Reply::Error {
                rule: "invalid-lease".into(),
            },
        );
    }
    if leased_by_other(s, b, who, h, t) {
        return (
            b.clone(),
            Reply::Error {
                rule: "lease-held".into(),
            },
        );
    }
    let l = Lease {
        hash: h.into(),
        holder: who.into(),
        expires: t.saturating_add(dur),
        grant: lease_grant(b, who, g),
    };
    let expires = l.expires;
    let mut b2 = b.clone();
    b2.leases.retain(|l2| l2.hash != h);
    b2.leases.push(l);
    (b2, Reply::Leased { expires })
}

/// `release`: drops the leases of `who` on `h`.
pub fn release(b: &MailBox, who: &str, h: &str) -> (MailBox, Reply) {
    let mut b2 = b.clone();
    b2.leases.retain(|l| !(l.hash == h && l.holder == who));
    (b2, Reply::Released)
}

/// `blobExpired`: a ttl payload past its time, or an unacked opaque payload on the relay past
/// `addedAt + unfetchedTtl` (D3, D11).
pub fn blob_expired(b: &MailBox, t: Time, e: &Entry) -> bool {
    (match e.retention {
        Retention::Ttl { expires_at } => expires_at <= t,
        _ => false,
    }) || (b.host == Host::Relay
        && e.is_opaque
        && !e.acked
        && e.record.added_at.saturating_add(b.unfetched_ttl) <= t)
}

/// `timeoutDue`: a message with a passed deadline, no reply and no timeout.
pub fn timeout_due(b: &MailBox, t: Time, r: &Entry) -> bool {
    r.kind == Kind::Message && deadline_passed(r, t) && !has_reply(b, r) && !has_timeout(b, r)
}

/// `timeoutEntry`: the timeout entry of request `r`, written at transaction `tx` and node time `t`
/// (D6).
pub fn timeout_entry(b: &MailBox, tx: u64, t: Time, r: &Entry) -> Entry {
    let mut record = r.record.clone();
    record.added_at = t;
    Entry {
        seq: tx,
        hash: timeout_hash(&r.hash),
        kind: Kind::TimedOut {
            request: r.hash.clone(),
        },
        sender: b.owner.clone(),
        record,
        custody: r.custody,
        is_opaque: r.is_opaque,
        retention: Retention::Forever,
        deadline: None,
        acked: false,
        blob: false,
    }
}

/// `expireBlobs`: `b` with every expired payload blob dropped; the entries stay.
pub fn expire_blobs(b: &MailBox, t: Time) -> MailBox {
    let mut b2 = b.clone();
    b2.entries = b
        .entries
        .iter()
        .map(|e| {
            if blob_expired(b, t, e) {
                let mut e2 = e.clone();
                e2.blob = false;
                e2
            } else {
                e.clone()
            }
        })
        .collect();
    b2
}

/// `tick`: blob expiry, then the earliest due request's timeout, if the sequence allows.
pub fn tick(b: &MailBox, tx: u64, t: Time) -> (MailBox, Reply) {
    let b1 = expire_blobs(b, t);
    let due = b1.entries.iter().find(|r| timeout_due(&b1, t, r)).cloned();
    match due {
        Some(r) => {
            if tx <= b.last || t < b.last_at {
                (b1, Reply::Idle)
            } else {
                let e = timeout_entry(&b1, tx, t, &r);
                let mut b2 = b1;
                b2.entries.push(e);
                b2.last = tx;
                b2.last_at = t;
                (b2, Reply::Appended { seq: tx })
            }
        }
        None => (b1, Reply::Idle),
    }
}

/// `apply`.
pub fn apply(s: &State, b: &MailBox, op: &Op) -> (MailBox, Reply) {
    match op {
        Op::Arrive { tx, at, a } => arrive(b, *tx, *at, a),
        Op::Pull {
            who,
            g,
            cursor,
            f,
            limit,
            at,
        } => pull(s, b, who, g.as_ref(), *cursor, f, *limit, *at),
        Op::Ack { who, g, target, at } => ack(s, b, who, g.as_ref(), target, *at),
        Op::Claim { who, g, h, dur, at } => claim(s, b, who, g.as_ref(), h, *dur, *at),
        Op::Release { who, h, .. } => release(b, who, h),
        Op::Tick { tx, at } => tick(b, *tx, *at),
    }
}

/// Operations in order: the final box and the reply of each (the oracle's `mailbox-trace`).
pub fn run(s: &State, b: &MailBox, ops: &[Op]) -> (MailBox, Vec<Reply>) {
    let mut cur = b.clone();
    let mut replies = Vec::with_capacity(ops.len());
    for op in ops {
        let (b2, r) = apply(s, &cur, op);
        cur = b2;
        replies.push(r);
    }
    (cur, replies)
}

/// `subscriptionDeliveries` (D9): the entries after `c` its filter matches and `mayPull` allows at
/// each entry's own node time, up to the first entry at whose node time the grant's chain is
/// revoked, where the stream closes with `grant-revoked`.
pub fn subscription_deliveries(
    s: &State,
    b: &MailBox,
    who: &Vid,
    g: Option<&Grant>,
    c: u64,
    f: &PullFilter,
) -> Vec<Entry> {
    b.entries
        .iter()
        .filter(|e| e.seq > c && filter_matches(f, e))
        .take_while(|e| match g {
            Some(g) => !chain_revoked(s, &g.id, e.record.added_at),
            None => true,
        })
        .filter(|e| may_pull(s, b, who, g, e, e.record.added_at))
        .cloned()
        .collect()
}

/// Whether a reply is the `error` of `rule`.
pub fn is_error(r: &Reply, rule: &str) -> bool {
    matches!(r, Reply::Error { rule: x } if x == rule)
}
