//! Every statement the ingest paths write is in a named graph (m3-part-graphs tasks 1.1 and 2.1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use common::*;
use cz_store::tiramemsu::Value;
use serde_json::json;

/// The live statements that are in no named graph, as `(subject, predicate)`, leaving out the store
/// identity, schema declarations and the membership rows themselves.
fn ungrouped(store: &cz_store::OwnerStore) -> Vec<(Value, Value)> {
    let view = store.db().now();
    let mut in_graph = BTreeSet::new();
    for g in view.graphs().unwrap() {
        in_graph.extend(view.graph_members(g).unwrap());
    }
    let mut out = Vec::new();
    for t in view.triples(None, None, None).unwrap() {
        let (s, p) = (view.decode(t.s).unwrap(), view.decode(t.p).unwrap());
        let skip = in_graph.contains(&t.eid)
            || s == Value::iri(cz_store::vocab::STORE)
            || matches!(&p, Value::Iri(i) if i.starts_with("urn:tiramemsu:sys:"));
        if !skip {
            out.push((s, p));
        }
    }
    out
}

// @tg: verifies:: [[openspec:owner-storage#Every statement is in the graph of its part#No statement without a named graph]] {level: integration}
#[test]
fn ingest_leaves_no_statement_in_the_default_graph() {
    let env = Env::new();
    let o = &env.owner;
    // a projected record, a refused message (receipt) and a swapped-data refusal
    let doc = serde_json::to_vec(&json!({
        "@context": {"name": "http://schema.org/name"},
        "@id": "urn:example:a",
        "name": "a",
    }))
    .unwrap();
    let m = with_data(msg(&o.did, "create", &["doc"]), "application/ld+json", &doc);
    env.ingest(signed(o, &m, Some(&doc)), &open_inputs());
    let m2 = with_data(msg(&o.did, "create", &["doc2"]), "application/json", b"{}");
    env.ingest(signed(o, &m2, Some(b"{\"x\":1}")), &open_inputs());
    assert_eq!(
        ungrouped(&env.store),
        vec![],
        "statements in no named graph"
    );
}
