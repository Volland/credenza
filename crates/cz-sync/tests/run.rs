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
