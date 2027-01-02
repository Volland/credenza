//! Task 2.4: merging a filtered export reproduces the exported graphs, keeps the origin
//! transaction, records the receiver's own transaction time, and leaves the cursor alone when the
//! merge fails. On SQLite and redb.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use tiramemsu::{
    AssertOpts, Eid, Error, MergeOptions, SparqlResult, TxDatalog, TxOptions, Valid, Value,
};

/// Adds to G1 of the source a statement valid in `[100, 200)` and one that is asserted and then
/// retracted explicitly, so the merge has valid time and retractions to reproduce.
fn with_valid_time_and_retraction(f: &Fixture) -> (Eid, Eid) {
    let mut timed = Eid::new(0);
    let mut gone = Eid::new(0);
    f.src
        .transact(TxOptions::default(), |tx| {
            let t = tx.assert(
                iri("t"),
                iri("p"),
                Value::str("timed"),
                Valid::between(100, 200),
            )?;
            timed = t.eid();
            tx.add_to_graph(timed, iri(G1), AssertOpts::default())?;
            let g = tx.assert(iri("g"), iri("p"), Value::str("gone"), Valid::ALWAYS)?;
            gone = g.eid();
            tx.add_to_graph(gone, iri(G1), AssertOpts::default())?;
            Ok(())
        })
        .unwrap();
    f.src
        .transact(TxOptions::default(), |tx| tx.retract(gone).map(|_| ()))
        .unwrap();
    (timed, gone)
}

fn lexicals_at(db: &tiramemsu::Db, t: i64) -> Vec<String> {
    let view = db.now().valid_at(t);
    let mut out: Vec<String> = view
        .triples(None, None, None)
        .unwrap()
        .iter()
        .map(|r| view.decode(r.o).unwrap().lexical())
        .collect();
    out.sort();
    out
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Filtered merge reproduces the partition#Round trip]] {level: integration}
#[test]
fn filtered_merge_round_trip() {
    for b in BACKENDS {
        let f = fixture(b);
        with_valid_time_and_retraction(&f);
        let cs = f.src.export_changes(0, &graphs(&[G1])).unwrap();
        f.dst.merge(&cs, &MergeOptions::default()).unwrap();
        assert_eq!(
            canonical_set(&f.dst, Some(G1)),
            canonical_set(&f.src, Some(G1)),
            "{b:?}: (canonical id, content, valid time, retracted, kind) of G1 on both sides"
        );
        // nothing of G2 or the default graph arrived
        assert!(
            canonical_set(&f.dst, Some(G2)).is_empty(),
            "{b:?}: no G2 statement on the receiver"
        );
        let all = lexicals_at(&f.dst, 150);
        assert!(!all.contains(&"two".to_string()), "{b:?}");
        assert!(!all.contains(&"default".to_string()), "{b:?}");
        // valid-time reads agree at the boundaries of [100, 200)
        for (t, timed) in [(99, false), (100, true), (199, true), (200, false)] {
            let dst = lexicals_at(&f.dst, t);
            assert_eq!(dst.contains(&"timed".to_string()), timed, "{b:?} at {t}");
            assert!(dst.contains(&"one".to_string()), "{b:?} at {t}");
            assert!(
                !dst.contains(&"gone".to_string()),
                "{b:?}: retracted at {t}"
            );
        }
    }
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Filtered merge reproduces the partition#Origin transaction kept]] {level: integration}
#[test]
fn filtered_merge_origin_transaction_kept() {
    for b in BACKENDS {
        let f = fixture(b);
        let cs = f.src.export_changes(f.base_t, &graphs(&[G1])).unwrap();
        let report = f.dst.merge(&cs, &MergeOptions::default()).unwrap();
        let merged = report
            .inserted
            .iter()
            .find(|m| m.oid().counter() == Some(f.g1_a.n()))
            .unwrap();
        // the receiver's own transaction time for the statement is the merge transaction
        let t_add = f
            .dst
            .history()
            .triples(None, None, None)
            .unwrap()
            .into_iter()
            .find(|t| t.eid == *merged)
            .unwrap()
            .t_add;
        assert_eq!(
            t_add.0,
            f.dst.last_t().unwrap(),
            "{b:?}: receiver transaction time"
        );
        // and it is related by tm:mergedFrom to the transaction it originated in
        let q = format!(
            "SELECT ?t WHERE {{ <{}> <urn:tiramemsu:tm:mergedFrom> ?t }}",
            Value::Stmt(*merged).lexical()
        );
        let SparqlResult::Solutions(sol) = f.dst.now().sparql(&q).unwrap() else {
            panic!("expected solutions");
        };
        assert_eq!(sol.rows.len(), 1, "{b:?}: {:?}", sol.rows);
        let tx = sol.rows[0][0].clone().unwrap().lexical();
        assert!(
            tx.ends_with(&format!(".{}", f.t_a)),
            "{b:?}: the origin transaction {} in {tx}",
            f.t_a
        );
    }
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Filtered merge reproduces the partition#Failed merge keeps the cursor]] {level: integration}
#[test]
fn filtered_merge_failed_merge_keeps_the_cursor() {
    for b in BACKENDS {
        let f = fixture(b);
        // a G1 statement the receiver's own constraint refuses at commit
        f.dst
            .transact(TxOptions::default(), |tx| {
                tx.store_program(
                    Value::iri("urn:tiramemsu:v:policies"),
                    "constraint no_banned error :- v:banned(X, Y).\n",
                )?;
                tx.enforce(Value::iri("urn:tiramemsu:v:policies"), true)?;
                Ok(())
            })
            .unwrap();
        f.src
            .transact(TxOptions::default(), |tx| {
                let s = tx.assert(
                    Value::iri("urn:tiramemsu:v:x"),
                    Value::iri("urn:tiramemsu:v:banned"),
                    Value::iri("urn:tiramemsu:v:y"),
                    Valid::ALWAYS,
                )?;
                tx.add_to_graph(s.eid(), iri(G1), AssertOpts::default())?;
                Ok(())
            })
            .unwrap();
        let cs = f.src.export_changes(f.base_t, &graphs(&[G1])).unwrap();
        let before = canonical_set(&f.dst, None);
        let err = f.dst.merge(&cs, &MergeOptions::default()).unwrap_err();
        assert!(
            matches!(err, Error::ConstraintViolated { .. }),
            "{b:?}: {err}"
        );
        assert_eq!(
            canonical_set(&f.dst, None),
            before,
            "{b:?}: nothing was written"
        );
        assert!(
            f.dst
                .sync_peers()
                .unwrap()
                .iter()
                .all(|p| p.received_to_t == 0),
            "{b:?}: the cursor for the source did not move"
        );
    }
}

#[test]
fn a_committed_merge_moves_the_cursor_to_the_end_of_the_range() {
    for b in BACKENDS {
        let f = fixture(b);
        let cs = f.src.export_changes(f.base_t, &graphs(&[G1])).unwrap();
        f.dst.merge(&cs, &MergeOptions::default()).unwrap();
        let peers = f.dst.sync_peers().unwrap();
        assert!(
            peers.iter().any(|p| p.received_to_t == cs.to_t),
            "{b:?}: {peers:?} should hold {}",
            cs.to_t
        );
    }
}
