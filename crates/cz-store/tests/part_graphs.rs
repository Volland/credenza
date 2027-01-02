//! Item metadata joins the graph of its part (m3-part-graphs task 1.1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod part_graphs {
    use cz_store::tiramemsu::Value;
    use cz_store::{NodeTime, RECEIPT_GRAPH, Refusal, Retention, vocab};

    use crate::common::*;

    const T0: NodeTime = NodeTime(1_700_000_000_000);

    fn members(store: &cz_store::OwnerStore, graph: &str) -> Vec<(Value, Value)> {
        let view = store.db().history();
        let Some(g) = view.encode(&Value::iri(graph)).unwrap() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in view.graph_members(g).unwrap() {
            for t in view.triples(None, None, None).unwrap() {
                if t.eid == e {
                    out.push((view.decode(t.s).unwrap(), view.decode(t.p).unwrap()));
                }
            }
        }
        out
    }

    // @tg: verifies:: [[openspec:owner-storage#Every statement is in the graph of its part#Item metadata survives an update or delete of its record]] {level: integration}
    #[test]
    fn record_item_metadata_is_in_the_item_graph_not_the_data_graph() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"data"), Retention::Forever, T0);
        let item = members(&store, &format!("urn:cz:item:{}", w.cid));
        let predicates: Vec<_> = item.iter().map(|(_, p)| p.clone()).collect();
        for p in [
            vocab::KIND,
            vocab::RECEIVED_AT,
            vocab::RETENTION,
            vocab::DATA_CID,
        ] {
            assert!(
                predicates.contains(&Value::iri(p)),
                "{p} is in the item graph"
            );
        }
        assert!(
            members(&store, &vocab::record_graph(&w.cid)).is_empty(),
            "the data graph holds none of the item metadata"
        );
    }

    // @tg: verifies:: [[openspec:owner-storage#Every statement is in the graph of its part#Receipts are in the receipt graph]] {level: integration}
    #[test]
    fn receipt_metadata_is_in_the_receipt_graph() {
        let env = Env::new();
        let store = env.create(ALICE);
        store
            .write_refusal(&Refusal {
                sender: "did:example:bob",
                payload: b"refused",
                received_at: T0,
                stage: "admit",
                rule: "admit/unknown",
            })
            .unwrap();
        let got = members(&store, RECEIPT_GRAPH);
        for p in [vocab::KIND, vocab::SENDER, vocab::STAGE, vocab::RULE] {
            assert!(
                got.iter().any(|(_, gp)| *gp == Value::iri(p)),
                "{p} is in the receipt graph"
            );
        }
    }
}
