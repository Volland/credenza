//! Task 5.2 (model side): `export_of` refines `Credenza.Sync.exportOwner` and `exportRelay`: the
//! recorded `sync-export` cases of the Lean corpus agree on the range, the statement ids and the
//! erasure log, the owner export never carries owner-custody statements beyond the relay
//! partition, and the relay export carries only node-origin node records and receipts.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::sync::{Origin, Side};
use cz_sync::{export_of, export_out, in_relay_partition};
use serde_json::{Value, json};

fn cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/sync/sync.jsonl"
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|c| c["kind"] == "sync-export")
        .collect()
}

#[test]
fn export_agrees_with_the_lean_corpus() {
    let cs = cases();
    assert!(!cs.is_empty());
    for c in &cs {
        let id = c["id"].as_str().unwrap();
        let sd: Side = serde_json::from_value(c["side"].clone()).unwrap();
        let since = c["since"].as_u64().unwrap();
        assert_eq!(json!(export_out(&sd, since)), c["expect"], "{id}");
    }
}

#[test]
fn exports_stay_inside_their_partition_and_range() {
    for c in &cases() {
        let id = c["id"].as_str().unwrap();
        let sd: Side = serde_json::from_value(c["side"].clone()).unwrap();
        let since = c["since"].as_u64().unwrap();
        let cs = export_of(&sd, since);
        assert_eq!(cs.since, since, "{id}: since");
        assert!(cs.upto >= since, "{id}: upto");
        for st in &cs.stmts {
            match sd.role {
                Origin::Owner => assert!(
                    in_relay_partition(st),
                    "{id}: {} leaves the partition",
                    st.sid
                ),
                Origin::Node => assert_eq!(st.origin, Origin::Node, "{id}: {}", st.sid),
            }
        }
        for e in &cs.erasures {
            assert!(e.tx > since, "{id}: erasure in range");
        }
    }
}
