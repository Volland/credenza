//! The mailbox over a real owner file (m2-mailbox tasks 5.1–5.9): messages ingested through the
//! ordinary pipeline under an installed protocol, then pulled, acked, leased, ticked and
//! subscribed through `cz_mailbox::Mailbox`.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

#[path = "../../cz-protocol/tests/common/mod.rs"]
mod common;

use common::store::*;
use common::{doc, ty};
use cz_ingest::mailbox::ACKED;
use cz_ingest::{HeldEnvelope, IngestOutcome, hold_opaque};
use cz_mailbox::{Mailbox, Settings};
use cz_model::mailbox::{AckTarget, Entry, Kind, PullFilter, Reply};
use cz_model::{Action, Cond, Filter, Grant, GrantKind, Scope, Stage, State, Time, Window};
use cz_store::{Cid, NodeTime, StoreError};
use serde_json::{Value, json};

const URI: &str = "https://example.org/inbox";
const HOUR: i64 = 3_600_000;

/// `note` (until-ack), `post` (kept forever) and `request` with an `answer` due within an hour.
fn protocol() -> Value {
    let mut note = ty(json!([{"who": "anyone", "can": ["create"]}]));
    note["retention"] = json!("until-ack");
    let post = ty(json!([{"who": "anyone", "can": ["create"]}]));
    let mut request = ty(json!([{"who": "anyone", "can": ["create"]}]));
    request["response"] = json!({"path": "request/answer", "ttl": "PT1H"});
    request["answer"] = ty(json!([{"who": "anyone", "can": ["create"]}]));
    doc(URI, json!({"note": note, "post": post, "request": request}))
}

struct World {
    env: Env,
    hash: String,
    bob: Party,
    carol: Party,
    agent: Party,
    agent_b: Party,
}

fn world() -> World {
    let env = Env::new();
    let bob = bob();
    let carol = party(3);
    env.import_peer(&bob.did);
    env.import_peer(&carol.did);
    let hash = env.install(&protocol());
    World {
        env,
        hash,
        bob,
        carol,
        agent: agent(),
        agent_b: party(7),
    }
}

fn t(n: NodeTime) -> Time {
    u64::try_from(n.0).unwrap()
}

impl World {
    /// A message of `from` at `path`, admitted at `at`.
    fn send(&self, from: &Party, path: &[&str], parent: Option<&Cid>, at: NodeTime) -> Cid {
        let mut m = msg(&from.did, "create", URI, &self.hash, path);
        if let Some(c) = parent {
            m["parent"] = json!(c.to_string());
        }
        let data = serde_json::to_vec(&json!({"at": at.0})).unwrap();
        let m = with_data(m, "application/json", &data);
        let related = related(&[&self.bob.did, &self.carol.did]);
        admitted(
            &self
                .env
                .ingest_with(signed(from, &m, Some(&data)), &related, at),
        )
    }

    fn grant(&self, id: &str, who: &Party, actions: Vec<Action>, path: &[&str]) -> Grant {
        Grant {
            id: id.to_string(),
            kind: GrantKind::Delegation,
            issuer: self.env.owner.did.clone(),
            grantee: who.did.clone(),
            scope: Scope {
                protocol: self.hash.clone(),
                path: path.iter().map(|s| s.to_string()).collect(),
                actions,
                window: Window {
                    start: 0,
                    stop: None,
                },
                depth: 0,
                history: true,
                condition: Cond::Always,
                filter: Filter::Any,
            },
            parent: None,
            proof_ok: true,
        }
    }

    fn ga(&self) -> Grant {
        self.grant("gA", &self.agent, vec![Action::Read, Action::Process], &[])
    }

    fn gb(&self) -> Grant {
        self.grant(
            "gB",
            &self.agent_b,
            vec![Action::Read, Action::Process],
            &[],
        )
    }

    fn g_read(&self) -> Grant {
        self.grant("gRead", &self.agent, vec![Action::Read], &[])
    }

    fn state(&self, revoked: &[(&str, NodeTime)]) -> State {
        State {
            owner: self.env.owner.did.clone(),
            protocols: vec![],
            grants: vec![self.ga(), self.gb(), self.g_read()],
            revoked: revoked
                .iter()
                .map(|(g, at)| (g.to_string(), t(*at)))
                .collect(),
            records: vec![],
            relationships: vec![],
            facts: vec![],
            max_depth: 3,
        }
    }

    fn owner(&self) -> String {
        self.env.owner.did.clone()
    }
}

fn hashes(es: &[Entry]) -> Vec<String> {
    es.iter().map(|e| e.hash.clone()).collect()
}

/// Entries are the admitted messages, in transaction order, with the receipt's facts; a refusal
/// is a receipt outside the sequence and a duplicate adds nothing.
// @tg: verifies:: [[openspec:mailbox#The mailbox sequence is the transaction number#Gaps are allowed]]
// @tg: verifies:: [[openspec:mailbox#Duplicate arrivals are idempotent#Sender retries]]
// @tg: verifies:: [[openspec:mailbox#Refused arrivals get a receipt but no entry#Stranger refused]]
#[test]
fn entries_are_receipts_in_transaction_order() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let n1 = w.send(&w.bob, &["note"], None, T0);
    let t1 = w.env.store.last_t().unwrap();
    let p1 = w.send(&w.carol, &["post"], None, later(T0, 5));
    let t2 = w.env.store.last_t().unwrap();
    // A retransmission is `Existing` and adds no entry.
    let mut m = msg(&w.bob.did, "create", URI, &w.hash, &["note"]);
    let data = serde_json::to_vec(&json!({"at": T0.0})).unwrap();
    m = with_data(m, "application/json", &data);
    let again = w.env.ingest_with(
        signed(&w.bob, &m, Some(&data)),
        &related(&[&w.bob.did]),
        later(T0, 9),
    );
    assert!(matches!(again, IngestOutcome::Existing { .. }));
    // A stranger without a relationship is refused: a receipt, no entry.
    let stranger = party(9);
    let sm = with_data(
        msg(&stranger.did, "create", URI, &w.hash, &["note"]),
        "application/json",
        &data,
    );
    let refused_o = w
        .env
        .ingest_with(signed(&stranger, &sm, Some(&data)), &empty(), later(T0, 10));
    assert!(matches!(refused_o, IngestOutcome::Refused { .. }));

    let s = w.state(&[]);
    let es = mb
        .entries_after(&s, 0, &PullFilter::default(), t(later(T0, 20)))
        .unwrap();
    let mine: Vec<&Entry> = es.iter().filter(|e| e.record.protocol == w.hash).collect();
    assert_eq!(mine.len(), 2);
    assert_eq!(
        (mine[0].hash.as_str(), mine[0].seq),
        (n1.to_string().as_str(), t1)
    );
    assert_eq!(
        (mine[1].hash.as_str(), mine[1].seq),
        (p1.to_string().as_str(), t2)
    );
    assert!(t1 < t2);
    assert_eq!(mine[0].sender, w.bob.did);
    assert_eq!(mine[0].retention, cz_model::mailbox::Retention::UntilAck);
    assert_eq!(mine[1].retention, cz_model::mailbox::Retention::Forever);
    assert!(mine[0].blob && !mine[0].acked && !mine[0].is_opaque);
    assert_eq!(mine[0].record.added_at, t(T0));
    let b = mb.snapshot(&s, t(later(T0, 20))).unwrap();
    assert!(
        b.refused
            .iter()
            .any(|r| r.stage == Stage::Envelope || r.stage == Stage::Admission)
    );
    assert!(b.entries.iter().all(|e| e.sender != stranger.did));
}

/// The owner pulls everything after the cursor; a grantee only its grant's types; the filter
/// narrows; paging from the last sequence loses nothing.
// @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Agent with a protocol grant]]
// @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Filtered pull]]
// @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Filter cannot widen a grant]]
// @tg: verifies:: [[openspec:mailbox#Paging from the last sequence loses nothing#No gap between pages]]
#[test]
fn pull_owner_grantee_filter_and_paging() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let a = w.send(&w.bob, &["note"], None, T0);
    let b = w.send(&w.carol, &["post"], None, later(T0, 1));
    let c = w.send(&w.bob, &["note"], None, later(T0, 2));
    let s = w.state(&[]);
    let now = t(later(T0, 10));
    let all = PullFilter::default();
    let owner = w.owner();
    let ours = |es: Vec<Entry>| -> Vec<String> {
        hashes(
            &es.into_iter()
                .filter(|e| e.record.protocol == w.hash)
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        ours(mb.pull(&s, &owner, None, 0, &all, 50, now).unwrap()),
        [a.to_string(), b.to_string(), c.to_string()]
    );
    let notes_only = w.grant("gNotes", &w.agent, vec![Action::Read], &["note"]);
    let mut s2 = s.clone();
    s2.grants.push(notes_only.clone());
    assert_eq!(
        ours(
            mb.pull(&s2, &w.agent.did, Some(&notes_only), 0, &all, 50, now)
                .unwrap()
        ),
        [a.to_string(), c.to_string()]
    );
    let by_carol = PullFilter {
        protocol: None,
        sender: Some(w.carol.did.clone()),
    };
    assert_eq!(
        hashes(&mb.pull(&s, &owner, None, 0, &by_carol, 50, now).unwrap()),
        [b.to_string()]
    );
    // A filter on carol cannot widen a notes-only grant.
    assert!(
        mb.pull(&s2, &w.agent.did, Some(&notes_only), 0, &by_carol, 50, now)
            .unwrap()
            .is_empty()
    );
    // A stranger without a grant sees nothing.
    assert!(
        mb.pull(&s, &w.agent_b.did, None, 0, &all, 50, now)
            .unwrap()
            .is_empty()
    );
    // Pages of one, each from the last sequence returned, give the whole list.
    let mut cursor = 0;
    let mut paged = Vec::new();
    loop {
        let page = mb
            .pull(&s, &w.agent.did, Some(&w.ga()), cursor, &all, 1, now)
            .unwrap();
        let Some(e) = page.last() else { break };
        cursor = e.seq;
        paged.extend(page);
    }
    assert_eq!(ours(paged), [a.to_string(), b.to_string(), c.to_string()]);
}

/// Ack keeps the entry; an until-ack payload is erased, a forever one kept; a read-only grant
/// cannot ack; `upTo` acks only what the acker may ack.
// @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Agent acks an until-ack message]]
// @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Read-only agent cannot ack]]
// @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Forever retention keeps the blob]]
// @tg: verifies:: [[openspec:mailbox#Every accepted arrival has exactly one entry#Payload erased, entry stays]]
// @tg: verifies:: [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack#Agent acks up to its cursor]]
#[test]
fn ack_applies_retention_and_permission() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let note = w.send(&w.bob, &["note"], None, T0);
    let post = w.send(&w.bob, &["post"], None, later(T0, 1));
    let s = w.state(&[]);
    let now = t(later(T0, 10));
    let one = |c: &Cid| AckTarget::One { h: c.to_string() };
    assert_eq!(
        mb.ack(&s, &w.agent.did, Some(&w.g_read()), &one(&note), now)
            .unwrap(),
        Reply::Error {
            rule: "ack-not-permitted".into()
        }
    );
    assert_eq!(
        mb.ack(&s, &w.agent.did, Some(&w.ga()), &one(&note), now)
            .unwrap(),
        Reply::Acked { n: 1 }
    );
    assert_eq!(
        mb.ack(&s, &w.owner(), None, &one(&note), now + 1).unwrap(),
        Reply::Acked { n: 0 }
    );
    assert_eq!(
        mb.ack(&s, &w.owner(), None, &one(&post), now + 2).unwrap(),
        Reply::Acked { n: 1 }
    );
    let es = mb
        .entries_after(&s, 0, &PullFilter::default(), now + 3)
        .unwrap();
    let get = |c: &Cid| es.iter().find(|e| e.hash == c.to_string()).unwrap().clone();
    let (n, p) = (get(&note), get(&post));
    assert!(
        n.acked && !n.blob,
        "until-ack: acked, payload erased, entry kept"
    );
    assert!(p.acked && p.blob, "forever: acked, payload kept");
    let note_iri = cz_store::vocab::record_iri(&note);
    assert!(matches!(
        w.env.store.read_data(&note_iri),
        Err(StoreError::ContentErased)
    ));
    assert!(
        w.env
            .store
            .read_data(&cz_store::vocab::record_iri(&post))
            .unwrap()
            .is_some()
    );
    // `upTo`: a notes-only grant with process acks the notes up to the cursor, never the posts.
    let n2 = w.send(&w.carol, &["note"], None, later(T0, 20));
    let p2 = w.send(&w.carol, &["post"], None, later(T0, 21));
    let notes = w.grant(
        "gNP",
        &w.agent,
        vec![Action::Read, Action::Process],
        &["note"],
    );
    let mut s2 = s.clone();
    s2.grants.push(notes.clone());
    let last = mb
        .entries_after(&s2, 0, &PullFilter::default(), now + 30)
        .unwrap()
        .last()
        .unwrap()
        .seq;
    assert_eq!(
        mb.ack(
            &s2,
            &w.agent.did,
            Some(&notes),
            &AckTarget::UpTo { seq: last },
            now + 30
        )
        .unwrap(),
        Reply::Acked { n: 1 }
    );
    let es = mb
        .entries_after(&s2, 0, &PullFilter::default(), now + 31)
        .unwrap();
    assert!(es.iter().find(|e| e.hash == n2.to_string()).unwrap().acked);
    assert!(!es.iter().find(|e| e.hash == p2.to_string()).unwrap().acked);
    // The ack is a statement on the entry's subject, at the ack's node time.
    let view = w.env.store.db().now();
    let s_id = view
        .encode(&cz_store::tiramemsu::Value::iri(&note_iri))
        .unwrap()
        .unwrap();
    let p_id = view
        .encode(&cz_store::tiramemsu::Value::iri(ACKED))
        .unwrap()
        .unwrap();
    assert_eq!(view.triples(Some(s_id), Some(p_id), None).unwrap().len(), 1);
}

/// Leases are exclusive until expiry; a lease ends when its grant is revoked, and the next claim
/// replaces it at once.
// @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Competing consumers]]
// @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Lease expires]]
// @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Ack under another's lease]]
// @tg: verifies:: [[openspec:mailbox#Leases end when their grant is revoked#Agent revoked while holding a lease]]
#[test]
fn lease_exclusive_expiring_and_revoked() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let m = w.send(&w.bob, &["post"], None, T0);
    let h = m.to_string();
    let s = w.state(&[]);
    let t1 = t(later(T0, 1000));
    let (a, b) = (&w.agent.did, &w.agent_b.did);
    assert_eq!(
        mb.claim(&s, a, Some(&w.ga()), &h, 30_000, t1).unwrap(),
        Reply::Leased {
            expires: t1 + 30_000
        }
    );
    assert_eq!(
        mb.claim(&s, b, Some(&w.gb()), &h, 30_000, t1 + 1).unwrap(),
        Reply::Error {
            rule: "lease-held".into()
        }
    );
    assert_eq!(
        mb.ack(
            &s,
            b,
            Some(&w.gb()),
            &AckTarget::One { h: h.clone() },
            t1 + 2
        )
        .unwrap(),
        Reply::Error {
            rule: "lease-held".into()
        }
    );
    let leases = mb.snapshot(&s, t1 + 3).unwrap().leases;
    assert_eq!(leases.len(), 1);
    assert_eq!(
        (leases[0].holder.as_str(), leases[0].grant.as_deref()),
        (a.as_str(), Some("gA"))
    );
    // After expiry, B claims.
    assert_eq!(
        mb.claim(&s, b, Some(&w.gb()), &h, 30_000, t1 + 30_000)
            .unwrap(),
        Reply::Leased {
            expires: t1 + 60_000
        }
    );
    assert_eq!(mb.release(&s, b, &h, t1 + 30_001).unwrap(), Reply::Released);
    assert!(mb.snapshot(&s, t1 + 30_002).unwrap().leases.is_empty());
    // A claims again; its grant is revoked; B claims at once, before A's lease would expire.
    let t2 = t1 + 40_000;
    assert_eq!(
        mb.claim(&s, a, Some(&w.ga()), &h, 30_000, t2).unwrap(),
        Reply::Leased {
            expires: t2 + 30_000
        }
    );
    let revoked = w.state(&[("gA", NodeTime(i64::try_from(t2 + 100).unwrap()))]);
    assert_eq!(
        mb.claim(&revoked, b, Some(&w.gb()), &h, 30_000, t2 + 100)
            .unwrap(),
        Reply::Leased {
            expires: t2 + 30_100
        }
    );
    let leases = mb.snapshot(&revoked, t2 + 101).unwrap().leases;
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].grant.as_deref(), Some("gB"));
    assert_eq!(
        mb.claim(&revoked, a, Some(&w.ga()), &h, 30_000, t2 + 102)
            .unwrap(),
        Reply::Error {
            rule: "ack-not-permitted".into()
        }
    );
    // Durations are capped at maxLease; zero is invalid.
    assert_eq!(
        mb.claim(&s, &w.owner(), None, &h, 0, t2 + 200_000).unwrap(),
        Reply::Error {
            rule: "invalid-lease".into()
        }
    );
}

/// A request without a reply times out once, at its deadline, in its own transaction; a late
/// reply is refused by the protocol check; a reply in time prevents the timeout.
// @tg: verifies:: [[openspec:mailbox#Requests time out at their deadline#No reply in time]]
// @tg: verifies:: [[openspec:mailbox#Requests time out at their deadline#Reply in time]]
// @tg: verifies:: [[openspec:mailbox#Late and unmatched replies are refused#Reply after the deadline]]
#[test]
fn tick_times_out_requests_once() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let req = w.send(&w.bob, &["request"], None, T0);
    let answered = w.send(&w.bob, &["request"], None, later(T0, 1));
    let _reply = w.send(
        &w.carol,
        &["request", "answer"],
        Some(&answered),
        later(T0, 10),
    );
    let s = w.state(&[]);
    assert_eq!(mb.tick(&s, t(later(T0, HOUR - 1))).unwrap(), Reply::Idle);
    let r = mb.tick(&s, t(later(T0, HOUR))).unwrap();
    let Reply::Appended { seq } = r else {
        panic!("expected a timeout, got {r:?}")
    };
    assert_eq!(seq, w.env.store.last_t().unwrap());
    assert_eq!(
        mb.tick(&s, t(later(T0, HOUR + 5))).unwrap(),
        Reply::Idle,
        "once only"
    );
    let es = mb
        .entries_after(&s, 0, &PullFilter::default(), t(later(T0, HOUR + 6)))
        .unwrap();
    let timeouts: Vec<&Entry> = es
        .iter()
        .filter(|e| matches!(e.kind, Kind::TimedOut { .. }))
        .collect();
    assert_eq!(timeouts.len(), 1);
    assert_eq!(
        timeouts[0].kind,
        Kind::TimedOut {
            request: req.to_string()
        }
    );
    assert_eq!(timeouts[0].seq, seq);
    // A late reply is refused (`reply-after-timeout`), with a receipt and no entry.
    let mut m = msg(&w.carol.did, "create", URI, &w.hash, &["request", "answer"]);
    m["parent"] = json!(req.to_string());
    let data = serde_json::to_vec(&json!({"late": true})).unwrap();
    let m = with_data(m, "application/json", &data);
    let late = w.env.ingest_with(
        signed(&w.carol, &m, Some(&data)),
        &related(&[&w.carol.did]),
        later(T0, HOUR + 7),
    );
    assert_eq!(
        refused(&late),
        (Stage::Admission, "reply-after-timeout".to_string())
    );
}

/// On the relay, a held owner-custody message is opaque: the owner sees it, a grantee never; its
/// payload is deleted `unfetchedTtl` after arrival unless acked.
// @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Agent pulls on the relay]]
// @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Owner never fetches]]
// @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Fetched in time]]
#[test]
fn tick_relay_expires_unfetched_opaque_payloads() {
    let w = world();
    let installed = w.env.installed();
    let ttl = 10 * HOUR;
    let mb = Mailbox::new(
        &w.env.store,
        &installed,
        Settings::relay(u64::try_from(ttl).unwrap()),
    );
    let held = |inner: &[u8], at: NodeTime| {
        hold_opaque(
            &w.env.store,
            &HeldEnvelope {
                sender: &w.bob.did,
                inner_receiver: &w.env.owner.did,
                size: 99,
                inner,
            },
            at,
        )
        .unwrap()
    };
    let never = held(b"sealed one", T0);
    let fetched = held(b"sealed two", later(T0, 1));
    let s = w.state(&[]);
    let now = t(later(T0, 10));
    let owner_view = mb
        .pull(&s, &w.owner(), None, 0, &PullFilter::default(), 50, now)
        .unwrap();
    assert!(
        owner_view
            .iter()
            .any(|e| e.hash == never && e.is_opaque && e.blob)
    );
    assert!(
        mb.pull(
            &s,
            &w.agent.did,
            Some(&w.ga()),
            0,
            &PullFilter::default(),
            50,
            now
        )
        .unwrap()
        .is_empty()
    );
    assert_eq!(
        mb.ack(
            &s,
            &w.owner(),
            None,
            &AckTarget::One { h: fetched.clone() },
            now
        )
        .unwrap(),
        Reply::Acked { n: 1 }
    );
    assert_eq!(mb.tick(&s, t(later(T0, ttl - 1))).unwrap(), Reply::Idle);
    assert!(
        w.env.store.read_data(&never).unwrap().is_some(),
        "kept before unfetchedTtl"
    );
    assert_eq!(mb.tick(&s, t(later(T0, ttl))).unwrap(), Reply::Idle);
    assert!(matches!(
        w.env.store.read_data(&never),
        Err(StoreError::ContentErased)
    ));
    let es = mb
        .entries_after(&s, 0, &PullFilter::default(), t(later(T0, ttl + 1)))
        .unwrap();
    let e = es.iter().find(|e| e.hash == never).unwrap();
    assert!(!e.blob && !e.acked, "entry kept, payload gone");
    assert!(es.iter().find(|e| e.hash == fetched).unwrap().acked);
}

/// A subscription delivers what the grantee may pull at each entry's time and ends with
/// `grant-revoked` once the grant's chain is revoked.
// @tg: verifies:: [[openspec:mailbox#Subscriptions end when their grant is revoked#Revocation during a subscription]]
// @tg: verifies:: [[openspec:mailbox#Subscriptions end when their grant is revoked#Pull after revocation]]
#[test]
fn subscribe_ends_when_the_grant_is_revoked() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let early = w.send(&w.bob, &["post"], None, T0);
    let s = w.state(&[]);
    let d = mb
        .subscribe_from(
            &s,
            &w.agent.did,
            Some(&w.ga()),
            0,
            &PullFilter::default(),
            t(later(T0, 5)),
        )
        .unwrap();
    assert!(d.entries.iter().any(|e| e.hash == early.to_string()));
    assert_eq!(d.ended, None);
    let rev = later(T0, 100);
    let late = w.send(&w.bob, &["post"], None, later(T0, 200));
    let revoked = w.state(&[("gA", rev)]);
    let d = mb
        .subscribe_from(
            &revoked,
            &w.agent.did,
            Some(&w.ga()),
            0,
            &PullFilter::default(),
            t(later(T0, 300)),
        )
        .unwrap();
    assert_eq!(d.ended, Some("grant-revoked"));
    assert!(
        d.entries.iter().all(|e| e.hash != late.to_string()),
        "nothing after the revocation"
    );
    assert!(
        mb.pull(
            &revoked,
            &w.agent.did,
            Some(&w.ga()),
            0,
            &PullFilter::default(),
            50,
            t(later(T0, 300))
        )
        .unwrap()
        .is_empty()
    );
}

/// Bob's messages keep their arrival order; interleaved senders follow transaction order.
// @tg: verifies:: [[openspec:mailbox#Order is FIFO per sender only#One sender, two messages]]
// @tg: verifies:: [[openspec:mailbox#Order is FIFO per sender only#Interleaved senders]]
#[test]
fn order_is_fifo_per_sender() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let b1 = w.send(&w.bob, &["post"], None, later(T0, 10));
    let c1 = w.send(&w.carol, &["post"], None, later(T0, 11));
    let b2 = w.send(&w.bob, &["post"], None, later(T0, 12));
    let c2 = w.send(&w.carol, &["post"], None, later(T0, 13));
    let s = w.state(&[]);
    let es = mb
        .entries_after(&s, 0, &PullFilter::default(), t(later(T0, 20)))
        .unwrap();
    let seq = |c: &Cid| es.iter().find(|e| e.hash == c.to_string()).unwrap().seq;
    assert!(seq(&b1) < seq(&b2), "Bob: time 10 before time 12");
    assert!(seq(&c1) < seq(&c2));
    assert!(
        seq(&b1) < seq(&c1) && seq(&c1) < seq(&b2) && seq(&b2) < seq(&c2),
        "transaction order"
    );
    assert!(
        es.windows(2).all(|p| p[0].seq < p[1].seq),
        "entries in sequence order"
    );
}

/// A grant whose window starts at 1 000 without history sees only the entry after its start.
// @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Entries before the grant start]]
#[test]
fn pull_respects_the_grant_window() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let early = w.send(&w.bob, &["post"], None, later(T0, 900));
    let late = w.send(&w.bob, &["post"], None, later(T0, 1_100));
    let mut g = w.grant("gWin", &w.agent, vec![Action::Read], &[]);
    g.scope.window.start = t(later(T0, 1_000));
    g.scope.history = false;
    let mut s = w.state(&[]);
    s.grants.push(g.clone());
    let es = mb
        .pull(
            &s,
            &w.agent.did,
            Some(&g),
            0,
            &PullFilter::default(),
            50,
            t(later(T0, 2_000)),
        )
        .unwrap();
    assert_eq!(hashes(&es), [late.to_string()]);
    assert!(es.iter().all(|e| e.hash != early.to_string()));
}

/// A consumer that crashes before acking restarts from its persisted cursor and gets the same
/// entries again; filtered pages of two cover every matching entry once.
// @tg: verifies:: [[openspec:mailbox#Paging from the last sequence loses nothing#Consumer crashes before acking]]
// @tg: verifies:: [[openspec:mailbox#Paging from the last sequence loses nothing#Filtered paging]]
#[test]
fn paging_survives_a_crash_and_filters() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let mine: Vec<Cid> = (0..5)
        .map(|i| w.send(&w.bob, &["post"], None, later(T0, 10 + i)))
        .collect();
    let s = w.state(&[]);
    let now = t(later(T0, 100));
    let g = w.ga();
    let all = PullFilter::default();
    let first = mb
        .pull(&s, &w.agent.did, Some(&g), 0, &all, 50, now)
        .unwrap();
    let cursor = first
        .iter()
        .find(|e| e.hash == mine[0].to_string())
        .unwrap()
        .seq
        - 1;
    let before = mb
        .pull(&s, &w.agent.did, Some(&g), cursor, &all, 50, now)
        .unwrap();
    // crash: nothing acked, restart from the same persisted cursor
    let again = mb
        .pull(&s, &w.agent.did, Some(&g), cursor, &all, 50, now + 1)
        .unwrap();
    assert_eq!(hashes(&before), hashes(&again));
    assert!(before.iter().all(|e| !e.acked));
    // filtered pages of two, each from the last sequence received
    let ours = PullFilter {
        protocol: Some(w.hash.clone()),
        sender: None,
    };
    let (mut c, mut seen) = (0, Vec::new());
    loop {
        let page = mb
            .pull(&s, &w.agent.did, Some(&g), c, &ours, 2, now)
            .unwrap();
        let Some(last) = page.last() else { break };
        assert!(page.len() <= 2);
        c = last.seq;
        seen.extend(hashes(&page));
    }
    assert_eq!(
        seen,
        mine.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "each once, in order"
    );
}

/// A message arriving again after its entry was acked and its payload erased is `existing`, and
/// the payload is not re-created.
// @tg: verifies:: [[openspec:mailbox#Duplicate arrivals are idempotent#Retry after the payload was erased]]
#[test]
fn retry_after_erasure_is_existing() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let m = msg(&w.bob.did, "create", URI, &w.hash, &["note"]);
    let data = serde_json::to_vec(&json!({"retry": 1})).unwrap();
    let m = with_data(m, "application/json", &data);
    let rel = related(&[&w.bob.did]);
    let note = admitted(&w.env.ingest_with(signed(&w.bob, &m, Some(&data)), &rel, T0));
    let s = w.state(&[]);
    let now = t(later(T0, 10));
    assert_eq!(
        mb.ack(
            &s,
            &w.owner(),
            None,
            &AckTarget::One {
                h: note.to_string()
            },
            now
        )
        .unwrap(),
        Reply::Acked { n: 1 }
    );
    let iri = cz_store::vocab::record_iri(&note);
    assert!(matches!(
        w.env.store.read_data(&iri),
        Err(StoreError::ContentErased)
    ));
    let last = w.env.store.last_t().unwrap();
    let again = w
        .env
        .ingest_with(signed(&w.bob, &m, Some(&data)), &rel, later(T0, 20));
    assert!(
        matches!(again, IngestOutcome::Existing { record } if record == note),
        "{again:?}"
    );
    assert_eq!(w.env.store.last_t().unwrap(), last, "nothing written");
    assert!(
        matches!(w.env.store.read_data(&iri), Err(StoreError::ContentErased)),
        "not re-created"
    );
}

/// A reply whose parent names no entry is refused `reply-unknown-request`.
// @tg: verifies:: [[openspec:mailbox#Late and unmatched replies are refused#Reply to nothing]]
#[test]
fn reply_to_nothing_is_refused() {
    let w = world();
    let mut m = msg(&w.carol.did, "create", URI, &w.hash, &["request", "answer"]);
    m["parent"] = json!(Cid::of(b"no such request").to_string());
    let data = serde_json::to_vec(&json!({"orphan": true})).unwrap();
    let m = with_data(m, "application/json", &data);
    let out = w.env.ingest_with(
        signed(&w.carol, &m, Some(&data)),
        &related(&[&w.carol.did]),
        T0,
    );
    assert_eq!(
        refused(&out),
        (Stage::Admission, "reply-unknown-request".to_string())
    );
}

// --- TSP payload operations (task 5.11) ----------------------------------------------------------

use cz_mailbox::wire::{self, Filter as WireFilter, Target, WireOp};

fn reply_of(payload: &[u8]) -> Value {
    wire::decode_reply(payload).unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(payload)))
}

/// The wire form is exactly the canonical one: shapes as specified, and unknown keys, nulls,
/// a wrong type or a non-canonical byte form are malformed.
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads#Operation shapes]]
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads#Malformed operation]]
#[test]
fn mailbox_ops_codec_is_strict() {
    let pull = WireOp::Pull {
        cursor: 7,
        filter: WireFilter {
            protocol: Some("P".into()),
            sender: None,
        },
        limit: 10,
    };
    let bytes = wire::encode_op(&pull, Some("gA"));
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        r#"{"grant":"gA","op":{"cursor":7,"filter":{"protocol":"P"},"limit":10,"t":"pull"},"type":"credenza/mailbox/v1"}"#
    );
    assert!(wire::is_op(&bytes));
    assert_eq!(wire::decode_op(&bytes), Some((pull, Some("gA".into()))));
    let shapes = [
        (
            WireOp::Ack {
                target: Target::One { h: "h1".into() },
            },
            r#"{"op":{"t":"ack","target":{"h":"h1","t":"one"}},"type":"credenza/mailbox/v1"}"#,
        ),
        (
            WireOp::Ack {
                target: Target::UpTo { seq: 4 },
            },
            r#"{"op":{"t":"ack","target":{"seq":4,"t":"upTo"}},"type":"credenza/mailbox/v1"}"#,
        ),
        (
            WireOp::Claim {
                h: "h1".into(),
                dur: 500,
            },
            r#"{"op":{"dur":500,"h":"h1","t":"claim"},"type":"credenza/mailbox/v1"}"#,
        ),
        (
            WireOp::Release { h: "h1".into() },
            r#"{"op":{"h":"h1","t":"release"},"type":"credenza/mailbox/v1"}"#,
        ),
        (
            WireOp::Subscribe {
                cursor: 0,
                filter: WireFilter::default(),
            },
            r#"{"op":{"cursor":0,"filter":{},"t":"subscribe"},"type":"credenza/mailbox/v1"}"#,
        ),
    ];
    for (op, json) in shapes {
        assert_eq!(String::from_utf8(wire::encode_op(&op, None)).unwrap(), json);
        assert_eq!(wire::decode_op(json.as_bytes()), Some((op, None)));
    }
    for bad in [
        // an extra key beside op, in op, in the filter and in the target
        r#"{"op":{"h":"h1","t":"release"},"priority":1,"type":"credenza/mailbox/v1"}"#,
        r#"{"op":{"h":"h1","priority":1,"t":"release"},"type":"credenza/mailbox/v1"}"#,
        r#"{"op":{"cursor":0,"filter":{"priority":1},"t":"subscribe"},"type":"credenza/mailbox/v1"}"#,
        r#"{"op":{"t":"ack","target":{"h":"h1","priority":1,"t":"one"}},"type":"credenza/mailbox/v1"}"#,
        // keys out of JCS order, whitespace, a null, a missing key, another type
        r#"{"type":"credenza/mailbox/v1","op":{"h":"h1","t":"release"}}"#,
        r#"{"op": {"h":"h1","t":"release"},"type":"credenza/mailbox/v1"}"#,
        r#"{"op":{"cursor":0,"filter":{"sender":null},"t":"subscribe"},"type":"credenza/mailbox/v1"}"#,
        r#"{"op":{"t":"release"},"type":"credenza/mailbox/v1"}"#,
        r#"{"op":{"h":"h1","t":"release"},"type":"credenza/mailbox/v2"}"#,
    ] {
        assert_eq!(wire::decode_op(bad.as_bytes()), None, "{bad}");
    }
    assert!(!wire::is_op(br#"{"type":"credenza/message/v1"}"#));
}

/// Operations from a TSP sender answer as the same local operations do, write no entry, and a
/// grant held by another VID or a malformed operation answers an error and changes nothing.
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads#Operations write no entry]]
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads#Grant of another grantee]]
// @tg: verifies:: [[openspec:tsp-messaging#Mailbox replies are sealed to the sender#Subscribe over TSP]]
#[test]
fn mailbox_ops_answer_like_local_operations() {
    let w = world();
    let installed = w.env.installed();
    let mb = Mailbox::new(&w.env.store, &installed, Settings::core());
    let n1 = w.send(&w.bob, &["note"], None, T0).to_string();
    let p1 = w.send(&w.carol, &["post"], None, later(T0, 1)).to_string();
    let s = w.state(&[]);
    let at = t(later(T0, 10));
    let all = WireFilter {
        protocol: Some(w.hash.clone()),
        sender: None,
    };
    let entries = |s: &State| hashes(&mb.entries_after(s, 0, &PullFilter::default(), at).unwrap());
    let before = entries(&s);

    // pull over TSP is the grantee's local pull
    let op = wire::encode_op(
        &WireOp::Pull {
            cursor: 0,
            filter: all.clone(),
            limit: 50,
        },
        Some("gA"),
    );
    let r = reply_of(&mb.handle_payload(&s, &w.agent.did, &op, at).unwrap());
    let local = mb
        .apply(
            &s,
            &cz_model::mailbox::Op::Pull {
                who: w.agent.did.clone(),
                g: Some(w.ga()),
                cursor: 0,
                f: PullFilter {
                    protocol: Some(w.hash.clone()),
                    sender: None,
                },
                limit: 50,
                at,
            },
        )
        .unwrap();
    assert_eq!(r, serde_json::to_value(&local).unwrap());
    assert_eq!(r["t"], "entries");
    // claim, release and ack answer as locally
    let claim = wire::encode_op(
        &WireOp::Claim {
            h: n1.clone(),
            dur: 1_000,
        },
        Some("gA"),
    );
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.agent.did, &claim, at).unwrap()),
        json!({"t": "leased", "expires": at + 1_000})
    );
    let rel = wire::encode_op(&WireOp::Release { h: n1.clone() }, Some("gA"));
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.agent.did, &rel, at).unwrap()),
        json!({"t": "released"})
    );
    let ack = wire::encode_op(
        &WireOp::Ack {
            target: Target::One { h: p1.clone() },
        },
        Some("gA"),
    );
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.agent.did, &ack, at).unwrap()),
        json!({"t": "acked", "n": 1})
    );
    // the owner acts without a grant
    let owner_pull = wire::encode_op(
        &WireOp::Pull {
            cursor: 0,
            filter: all.clone(),
            limit: 50,
        },
        None,
    );
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.owner(), &owner_pull, at).unwrap())["es"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // none of it is an entry
    assert_eq!(entries(&s), before);

    // a grant whose grantee is another VID, and a malformed operation
    let stolen = wire::encode_op(
        &WireOp::Claim {
            h: n1.clone(),
            dur: 1_000,
        },
        Some("gB"),
    );
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.agent.did, &stolen, at).unwrap()),
        json!({"t": "error", "rule": "no-authority"})
    );
    let bad = br#"{"op":{"h":"x","priority":1,"t":"release"},"type":"credenza/mailbox/v1"}"#;
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.agent.did, bad, at).unwrap()),
        json!({"t": "error", "rule": "payload-malformed"})
    );
    // the stolen claim left n1 free for its grantee
    let claim_b = wire::encode_op(
        &WireOp::Claim {
            h: n1.clone(),
            dur: 1_000,
        },
        Some("gB"),
    );
    assert_eq!(
        reply_of(&mb.handle_payload(&s, &w.agent_b.did, &claim_b, at).unwrap())["t"],
        "leased"
    );

    // subscribe delivers what a pull would, then ends once the grant is revoked
    let sub = wire::encode_op(
        &WireOp::Subscribe {
            cursor: 0,
            filter: all,
        },
        Some("gA"),
    );
    let d = reply_of(&mb.handle_payload(&s, &w.agent.did, &sub, at).unwrap());
    assert_eq!(
        (d["t"].as_str(), d["ended"].is_null()),
        (Some("delivery"), true)
    );
    assert_eq!(d["es"].as_array().unwrap().len(), 2);
    let revoked = w.state(&[("gA", later(T0, 20))]);
    let d = reply_of(
        &mb.handle_payload(&revoked, &w.agent.did, &sub, t(later(T0, 30)))
            .unwrap(),
    );
    assert_eq!(d["ended"], "grant-revoked");
}
