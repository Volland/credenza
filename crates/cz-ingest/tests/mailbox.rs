//! The mailbox arrival hook (m2-mailbox task 5.3): an arrival's sequence is its ingest
//! transaction, a duplicate returns the entry already there, a refusal is outside the sequence,
//! and a relay keeps one receipt per retransmitted opaque message.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_ingest::mailbox::{GRANT_HOLDER_PREFIX, LEASES, arrival_seq, item_seq};
use cz_ingest::{
    CompiledInputs, Effect, GrantEntry, GrantHooks, HeldEnvelope, HookHalt, HookMessage,
    IngestOutcome, TypeRules, hold_opaque,
};
use cz_jsonld::{ContextStore, PinManifest};
use cz_model::{Action, Grant, Hash, Host, Protocol, Rule, Time, Vid, Witness};

// @tg: verifies:: [[openspec:mailbox#The mailbox sequence is the transaction number#Regression is rejected]]
// @tg: verifies:: [[openspec:mailbox#Duplicate arrivals are idempotent#Sender retries]]
#[test]
fn mailbox_arrival_sequence_and_duplicates() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let inputs = open_builder().build().unwrap();
    let m = msg(&b.did, "create", &["thread"]);
    let first = env.ingest_at(signed(&b, &m, None), &inputs, T0);
    let seq = arrival_seq(&env.store, &first).unwrap().unwrap();
    assert_eq!(
        seq,
        env.store.last_t().unwrap(),
        "the arrival is the ingest transaction"
    );
    // A retransmission is `Existing` with the same sequence and writes nothing.
    let again = env.ingest_at(signed(&b, &m, None), &inputs, later(T0, 5));
    assert!(matches!(again, IngestOutcome::Existing { .. }), "{again:?}");
    assert_eq!(arrival_seq(&env.store, &again).unwrap(), Some(seq));
    assert_eq!(env.store.last_t().unwrap(), seq);
    // The next arrival gets a later transaction: the sequence never regresses.
    let next = env.ingest_at(
        signed(&b, &msg(&b.did, "create", &["thread", "x"]), None),
        &inputs,
        later(T0, 6),
    );
    if let Some(n) = arrival_seq(&env.store, &next).unwrap() {
        assert!(n > seq);
    }
}

// @tg: verifies:: [[openspec:mailbox#Refused arrivals get a receipt but no entry#Stranger refused]]
#[test]
fn mailbox_arrival_refusal_is_outside_the_sequence() {
    let env = Env::new();
    let stranger = party(9);
    let inputs = open_builder().build().unwrap();
    let before = env.store.last_t().unwrap();
    let out = env.ingest_at(
        signed(&stranger, &msg(&stranger.did, "create", &["thread"]), None),
        &inputs,
        T0,
    );
    let IngestOutcome::Refused { receipt, .. } = &out else {
        panic!("expected a refusal, got {out:?}");
    };
    assert_eq!(arrival_seq(&env.store, &out).unwrap(), None);
    // The receipt is written (its own transaction), but it is no mailbox entry.
    assert!(item_seq(&env.store, receipt).unwrap().unwrap() > before);
}

// @tg: verifies:: [[openspec:mailbox#Every accepted arrival has exactly one entry#Receipt-only message on the relay]]
#[test]
fn mailbox_arrival_relay_keeps_one_receipt_per_opaque_message() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let inputs = open_builder()
        .type_(
            P1,
            &["diary"],
            anyone(&[Action::Create]),
            open_rules().custody(cz_model::Custody::Owner),
        )
        .host(cz_model::Host::Relay)
        .build()
        .unwrap();
    let m = msg(&b.did, "create", &["diary"]);
    let one = env.ingest_at(signed(&b, &m, None), &inputs, T0);
    let two = env.ingest_at(signed(&b, &m, None), &inputs, later(T0, 1000));
    let (IngestOutcome::ReceiptOnly { receipt: r1 }, IngestOutcome::ReceiptOnly { receipt: r2 }) =
        (&one, &two)
    else {
        panic!("expected receipts, got {one:?} {two:?}");
    };
    assert_eq!(r1, r2, "a retransmission keeps the first receipt");
    assert_eq!(
        arrival_seq(&env.store, &one).unwrap(),
        arrival_seq(&env.store, &two).unwrap()
    );
    // Held nested messages too.
    let held = |at| {
        hold_opaque(
            &env.store,
            &HeldEnvelope {
                sender: &b.did,
                inner_receiver: &env.owner.did,
                size: 10,
                inner: b"inner",
            },
            at,
        )
        .unwrap()
    };
    let h1 = held(later(T0, 2000));
    let after = env.store.last_t().unwrap();
    assert_eq!(held(later(T0, 3000)), h1);
    assert_eq!(
        env.store.last_t().unwrap(),
        after,
        "nothing written for the retransmission"
    );
}

/// Inputs whose grant hook revokes `ids` (a revocation's whole subtree, as cz-grants computes it)
/// on every message: the pipeline's side of a revocation, without the grants protocol.
struct Revoking<'a> {
    base: &'a dyn CompiledInputs,
    ids: Vec<String>,
    protocol: cz_ingest::ProtocolRef,
}

impl GrantHooks for Revoking<'_> {
    fn protocol(&self) -> &cz_ingest::ProtocolRef {
        &self.protocol
    }
    fn present(&self, _m: &HookMessage<'_>) -> Result<Vec<GrantEntry>, HookHalt> {
        Ok(Vec::new())
    }
    fn admit(&self, m: &HookMessage<'_>, _w: &Witness) -> Result<Effect, HookHalt> {
        Ok(Effect::Revoke {
            ids: self.ids.clone(),
            by: m.sender.to_string(),
        })
    }
}

impl CompiledInputs for Revoking<'_> {
    fn protocols(&self) -> &[Protocol] {
        self.base.protocols()
    }
    fn grants(&self) -> &[Grant] {
        self.base.grants()
    }
    fn revoked(&self) -> &[(Hash, Time)] {
        self.base.revoked()
    }
    fn relationships(&self) -> &[Vid] {
        self.base.relationships()
    }
    fn facts(&self) -> &[(String, Vid)] {
        self.base.facts()
    }
    fn max_depth(&self) -> u64 {
        self.base.max_depth()
    }
    fn policy(&self) -> &[Rule] {
        self.base.policy()
    }
    fn type_rules(&self, protocol: &str, path: &[String]) -> Option<&TypeRules> {
        self.base.type_rules(protocol, path)
    }
    fn host(&self) -> Host {
        self.base.host()
    }
    fn contexts(&self) -> &dyn ContextStore {
        self.base.contexts()
    }
    fn pins(&self) -> &PinManifest {
        self.base.pins()
    }
    fn grant_hooks(&self) -> Option<&dyn GrantHooks> {
        Some(self)
    }
}

// @tg: verifies:: [[openspec:mailbox#Leases end when their grant is revoked#Agent revoked while holding a lease]]
#[test]
fn revocation_releases_leases_in_its_transaction() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let holder = |g: &str| format!("{GRANT_HOLDER_PREFIX}{g}");
    let until = later(T0, 600_000).0;
    for (key, g) in [
        ("urn:cz:record:e1", "gA"),
        ("urn:cz:record:e2", "gChild"),
        ("urn:cz:record:e3", "gOther"),
    ] {
        env.store
            .claim_lease(LEASES, key, &holder(g), T0, until)
            .unwrap();
    }
    env.store
        .claim_lease(LEASES, "urn:cz:record:e4", &env.owner.did, T0, until)
        .unwrap();
    let base = open_builder().build().unwrap();
    let inputs = Revoking {
        base: &base,
        ids: vec!["gA".into(), "gChild".into()],
        protocol: cz_ingest::ProtocolRef {
            uri: P1_URI.into(),
            hash: P1.into(),
        },
    };
    let now = later(T0, 1000);
    let out = env.ingest_at(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &inputs,
        now,
    );
    let seq = arrival_seq(&env.store, &out).unwrap().unwrap();
    assert_eq!(
        seq,
        env.store.last_t().unwrap(),
        "one transaction: the revocation's"
    );
    let mut left: Vec<(String, String)> = env
        .store
        .live_leases(LEASES, now)
        .unwrap()
        .into_iter()
        .map(|(k, l)| {
            let view = env.store.db().now();
            let cz_store::tiramemsu::Value::Iri(h) = view.decode(l.holder).unwrap() else {
                panic!("holder is an IRI");
            };
            (k, h)
        })
        .collect();
    left.sort();
    assert_eq!(
        left,
        [
            ("urn:cz:record:e3".to_string(), holder("gOther")),
            ("urn:cz:record:e4".to_string(), env.owner.did.clone()),
        ],
        "the revoked grant's and its subtree's leases are released; the rest stay"
    );
}
