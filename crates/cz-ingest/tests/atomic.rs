//! One transaction per message (record-ingest "Ingest is atomic"; task 5.15), checked with the
//! failpoint harness shared with cz-store (task 2.6) plus ingest's own points between the staged
//! parts of the transaction.
#![cfg(feature = "failpoints")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;

use common::*;
use cz_ingest::{IngestError, IngestOutcome, failpoints, ingest, inspect};
use cz_store::tiramemsu::Value;
use cz_store::{Cid, OpenMode, OwnerStore, StoreError, StoreHost};

fn note(n: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "@context": {"name": "http://schema.org/name", "seq": "http://schema.org/position"},
        "@id": format!("urn:example:note:{n}"),
        "name": format!("note {n}"),
        "seq": n,
    }))
    .unwrap()
}

/// Whether the record of `cid` is fully present (node, layers, blob, projection of `quads`
/// statements), fully absent, or neither.
#[derive(Debug, PartialEq, Eq)]
enum Presence {
    Full,
    Absent,
}

fn presence(store: &OwnerStore, cid: &Cid, quads: usize) -> Presence {
    let iri = cz_store::vocab::record_iri(cid);
    let item = store.item(&iri).unwrap();
    let rec = inspect::record(store, cid).unwrap();
    let view = store.db().now();
    let graph = view
        .encode(&Value::iri(&iri))
        .unwrap()
        .map_or(Vec::new(), |g| view.graph_members(g).unwrap());
    match (item, rec) {
        (Some(_), Some(r)) => {
            assert!(
                r.admitted_under.is_some() && r.author_signature.is_some(),
                "{r:?}"
            );
            assert_eq!(graph.len(), quads, "partial projection of {iri}");
            assert!(store.read_data(&iri).unwrap().is_some());
            Presence::Full
        }
        (None, None) => {
            let view = store.db().now();
            let s = view.encode(&Value::iri(&iri)).unwrap();
            assert!(
                s.is_none_or(|s| view.triples(Some(s), None, None).unwrap().is_empty()),
                "statements of {iri} without its item"
            );
            assert!(graph.is_empty());
            Presence::Absent
        }
        (i, r) => panic!("{iri}: item {i:?} but record {r:?}"),
    }
}

fn crashed(r: &Result<IngestOutcome, IngestError>, point: &str) -> bool {
    match r {
        Err(IngestError::InjectedCrash { point: p }) => {
            assert_eq!(*p, point);
            true
        }
        Err(IngestError::Store(StoreError::InjectedCrash { point: p })) => {
            assert_eq!(*p, point);
            true
        }
        Ok(_) => false,
        Err(e) => panic!("{point}: unexpected {e:?}"),
    }
}

// @tg: verifies:: [[openspec:record-ingest#Ingest is atomic#Failure during projection]]
#[test]
fn atomic_failure_during_projection() {
    for point in [
        "ingest:after-record-node",
        "ingest:after-layers",
        "ingest:after-cascade",
    ] {
        let env = Env::new();
        let o = &env.owner;
        let s = data_msg(o, &["doc"], "application/ld+json", &note(1));
        let cid = record_cid(&s);
        let t = env.store.last_t().unwrap();
        failpoints::arm(point);
        let r = ingest(&env.store, s.clone(), &open_inputs(), T0);
        assert!(crashed(&r, point), "{point}: {r:?}");
        assert_eq!(failpoints::armed(), None);
        assert_eq!(
            env.store.last_t().unwrap(),
            t,
            "{point}: a statement was committed"
        );
        assert_eq!(presence(&env.store, &cid, 0), Presence::Absent);
        // Redelivery completes it.
        admitted(&env.ingest(s, &open_inputs()));
    }
}

/// A delete whose cascade crashes leaves the target's graph whole.
#[test]
fn atomic_cascade_crash_keeps_the_target() {
    let env = Env::new();
    let o = &env.owner;
    let target = admitted(&env.ingest(
        data_msg(o, &["doc"], "application/ld+json", &note(7)),
        &open_inputs(),
    ));
    let n = inspect::graph(&env.store.db().now(), &target)
        .unwrap()
        .len();
    let del = set(
        msg(&o.did, "delete", &["doc"]),
        "parent",
        target.to_string(),
    );
    failpoints::arm("ingest:after-cascade");
    let r = ingest(&env.store, signed(o, &del, None), &open_inputs(), T0);
    assert!(crashed(&r, "ingest:after-cascade"));
    assert_eq!(
        inspect::graph(&env.store.db().now(), &target)
            .unwrap()
            .len(),
        n
    );
    assert_eq!(
        inspect::record(&env.store, &target)
            .unwrap()
            .unwrap()
            .replaced_by,
        None
    );
}

// @tg: verifies:: [[openspec:record-ingest#Ingest is atomic#Crash injection]]
#[test]
fn atomic_crash_injection() {
    let Env {
        dir,
        native,
        owner,
        store,
    } = Env::new();
    let host: Arc<dyn StoreHost> = native.clone();
    let inputs = open_inputs();
    let points: Vec<&'static str> = cz_store::failpoints::POINTS
        .iter()
        .copied()
        .filter(|p| p.starts_with("commit:"))
        .chain(failpoints::POINTS)
        .collect();
    // The projection size of every note (they differ only in their numbers).
    let quads = {
        let probe = Env::new();
        let c = admitted(&probe.ingest(
            data_msg(&probe.owner, &["doc"], "application/ld+json", &note(0)),
            &inputs,
        ));
        inspect::graph(&probe.store.db().now(), &c).unwrap().len()
    };
    let mut store = Some(store);
    let mut present = Vec::new();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for n in 0..1000u64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let point = points[usize::try_from(x % points.len() as u64).unwrap()];
        let s = data_msg(&owner, &["doc"], "application/ld+json", &note(n + 1));
        let cid = record_cid(&s);
        let st = store.take().unwrap();
        failpoints::arm(point);
        let r = ingest(&st, s, &inputs, later(T0, i64::try_from(n).unwrap()));
        failpoints::disarm();
        assert!(crashed(&r, point) || r.is_ok(), "{point}: {r:?}");
        // The process dies: drop the store, reopen it.
        drop(st);
        let st = OwnerStore::open(host.clone(), &owner.did, OpenMode::Write).unwrap();
        if presence(&st, &cid, quads) == Presence::Full {
            present.push(cid);
        }
        if n % 100 == 99 {
            for c in &present {
                assert_eq!(presence(&st, c, quads), Presence::Full);
            }
        }
        store = Some(st);
    }
    // Some crashes happened before and some after the commit.
    assert!(
        !present.is_empty() && present.len() < 1000,
        "{} present",
        present.len()
    );
    drop(dir);
}
