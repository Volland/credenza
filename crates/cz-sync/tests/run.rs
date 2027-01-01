//! Task 5.6 (model side): `export_out`, `import_out` and `run` reproduce, as JSON, the expected
//! result of every recorded case of the Lean `owner-sync` corpus (the traces included, with their
//! dropped, duplicated and reordered deliveries).
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::sync::{ChangeSet, Side, Step};
use cz_sync::{export_out, import_out, run};
use serde_json::{Value, json};

fn read<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v.clone()).unwrap()
}

// @tg: verifies:: [[openspec:owner-sync#Owner-custody content never reaches the relay#Forged change set with owner content]]
// @tg: verifies:: [[openspec:owner-sync#Owner export to the relay is exact#Empty range]]
// @tg: verifies:: [[openspec:owner-sync#Relay exports only node records and receipts#Relay tries to change policy]]
// @tg: verifies:: [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP#Second relay]]
// @tg: verifies:: [[openspec:owner-sync#Import trusts exactly the peer's key#Downgraded bundle]]
// @tg: verifies:: [[openspec:owner-sync#Owner origin takes precedence in conflicts#Concurrent edit of a public profile]]
// @tg: verifies:: [[openspec:owner-sync#Erasure propagates through sync#Owner erases a public post]]
// @tg: verifies:: [[openspec:owner-sync#Revoked node delegation stops sync#Relay pushes after revocation]]
// @tg: verifies:: [[openspec:owner-sync#Merged statements pass the ingest checks#Relay writes a record that breaks its shape]]
// @tg: verifies:: [[openspec:owner-sync#The erasure log reaches the relay#Restore on a new device]]
#[test]
fn run_agrees_with_every_recorded_lean_case() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/sync/sync.jsonl"
    );
    let mut n = 0;
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let id = c["id"].as_str().unwrap();
        let got = match c["kind"].as_str().unwrap() {
            "sync-export" => json!(export_out(
                &read::<Side>(&c["side"]),
                c["since"].as_u64().unwrap()
            )),
            "sync-import" => json!({"import": import_out(
                &read::<Side>(&c["side"]), &read::<ChangeSet>(&c["changeSet"]), c["at"].as_u64().unwrap())}),
            "sync-trace" => {
                let steps: Vec<Step> = read(&c["steps"]);
                json!({"observations": run(&read::<Side>(&c["owner"]), &read::<Side>(&c["relay"]), &steps)})
            }
            k => panic!("{id}: {k}"),
        };
        assert_eq!(got, c["expect"], "{id}");
        n += 1;
    }
    assert_eq!(n, 41);
}
