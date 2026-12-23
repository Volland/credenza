//! Structure is never deleted (task 2.10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod never_forget {
    use cz_store::tiramemsu::{TimeRef, Valid, Value};
    use cz_store::{ErasureRequest, ItemKind, ItemWrite, NodeTime, Retention, vocab};

    use crate::common::*;

    fn count(conn: &rusqlite::Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM triple", [], |r| r.get(0))
            .unwrap()
    }

    // @tg: verifies:: [[openspec:owner-storage#Structure is never deleted#Direct delete is rejected]]
    #[test]
    fn never_forget_direct_delete_is_rejected() {
        let env = Env::new();
        let store = env.create(ALICE);
        record(&store, 1, Some(b"data"), Retention::Forever, T0);
        drop(store);
        let conn = rusqlite::Connection::open(env.graph_path(ALICE)).unwrap();
        let before = count(&conn);
        assert!(before > 0);
        let del = conn.execute(
            "DELETE FROM triple WHERE rowid = (SELECT min(rowid) FROM triple)",
            [],
        );
        assert!(del.is_err(), "{del:?}");
        let all = conn.execute("DELETE FROM triple", []);
        assert!(all.is_err(), "{all:?}");
        let upd = conn.execute(
            "UPDATE triple SET o = s WHERE rowid = (SELECT min(rowid) FROM triple)",
            [],
        );
        assert!(upd.is_err(), "{upd:?}");
        assert_eq!(count(&conn), before);
        drop(conn);
        // the store still opens and reads
        let store = env.open(ALICE);
        assert_eq!(store.items().unwrap().len(), 1);
    }

    // @tg: verifies:: [[openspec:owner-storage#Structure is never deleted#Retraction keeps history]]
    #[test]
    fn never_forget_retraction_keeps_history() {
        let env = Env::new();
        let store = env.create(ALICE);
        let cid = message_cid(ALICE, 1);
        let iri = vocab::record_iri(&cid);
        let graph = Value::iri(vocab::record_graph(&cid));
        let subject = Value::iri("did:example:subject");
        store
            .commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: iri.clone(),
                    data: Some(b"{}"),
                    retention: Retention::Forever,
                    received_at: T0,
                }],
                |tx| {
                    for (p, o) in [("urn:test:p:name", "Alice"), ("urn:test:p:city", "Kyiv")] {
                        let e = tx
                            .assert(&subject, Value::iri(p), Value::str(o), Valid::ALWAYS)?
                            .eid();
                        tx.add_to_graph(e, &graph, Default::default())?;
                    }
                    Ok(())
                },
            )
            .unwrap();
        let projected = |view: &cz_store::tiramemsu::View<'_>| {
            let mut v = objects(view, "did:example:subject", "urn:test:p:name");
            v.extend(objects(view, "did:example:subject", "urn:test:p:city"));
            v
        };
        let before = projected(&store.db().now());
        assert_eq!(before.len(), 2);
        // retract the projection (as a retraction cascade would)
        let t = store
            .commit(&[], |tx| {
                let s = tx.encode(&subject)?;
                tx.retract_matching(Some(s), None, None)?;
                Ok(())
            })
            .unwrap()
            .t;
        assert!(projected(&store.db().now()).is_empty());
        assert_eq!(projected(&store.db().as_of(TimeRef::Tx(t - 1))), before);
    }

    #[test]
    fn never_forget_as_of_reads_see_erased_records() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"secret"), Retention::Forever, T0);
        let signed = Signer::new(ALICE, 1).erase_request(&w.cid);
        store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: w.cid,
                    signed: &signed,
                },
                NodeTime(T0.0 + 1),
            )
            .unwrap();
        // before the erasure the record and its key were there; after, the node still is
        let then = store.db().as_of(TimeRef::Tx(w.t));
        assert_eq!(
            objects(&then, &w.iri, vocab::KIND),
            vec![Value::iri(vocab::KIND_RECORD)]
        );
        assert_eq!(
            objects(&then, &w.iri, vocab::DATA_CID),
            vec![Value::str(w.data_cid.unwrap().to_string())]
        );
        assert!(objects(&then, &w.iri, vocab::ERASED_AT).is_empty());
        let now = store.db().now();
        assert_eq!(
            objects(&now, &w.iri, vocab::KIND),
            vec![Value::iri(vocab::KIND_RECORD)]
        );
        assert_eq!(
            objects(&now, &w.iri, vocab::DATA_CID),
            vec![Value::str(w.data_cid.unwrap().to_string())]
        );
        // the shredded key reads as erased in every view, past ones included
        assert_eq!(
            objects(&then, &w.iri, vocab::CONTENT_KEY),
            vec![Value::Erased]
        );
        // no statement was retracted by the erasure
        let history = store.db().history();
        assert!(
            history
                .triples(None, None, None)
                .unwrap()
                .iter()
                .all(|t| t.t_ret.is_none())
        );
    }
}
