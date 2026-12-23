//! The query suite (`tests/suite`) against an OPFS-backed owner store, in a dedicated Web Worker
//! in headless Chromium (`wasm-pack test --headless --chrome crates/cz-query -- --test browser`,
//! `scripts/ci.sh --wasm-query`): every answer must equal, byte for byte, the recorded answers the
//! native run (`tests/store.rs`) also equals (m1-records-api task 6.2).
#![cfg(all(target_family = "wasm", target_os = "unknown"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod suite;

use std::sync::Arc;

use cz_store::{OpenMode, OwnerStore, StoreHost};
use cz_store_opfs::{OpfsHost, OpfsOptions};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

// OPFS sync access handles exist only in a dedicated worker
wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The suite's answers on wasm32 over OPFS equal the recorded native answers.
// @tg: verifies:: [[openspec:record-queries#Every visible match is returned#Differential completeness]]
#[wasm_bindgen_test]
async fn query_suite_matches_native() {
    let base = OpfsHost::install(&OpfsOptions {
        directory: ".cz-query-test".to_string(),
        graph_capacity: 8,
        file_capacity: 200,
    })
    .await
    .unwrap();
    base.remove_all().unwrap();
    base.reserve(200, 8).await.unwrap();
    let host = base.scoped("suite").unwrap();
    let store = OwnerStore::open(
        Arc::new(host.clone()) as Arc<dyn StoreHost>,
        &suite::owner().did,
        OpenMode::Create,
    )
    .unwrap();
    let lines = suite::run(store);
    let want: Vec<&str> = suite::EXPECTED.lines().collect();
    assert_eq!(lines.len(), want.len());
    for (g, w) in lines.iter().zip(&want) {
        assert_eq!(g, w);
    }
    let _ = host.remove_all();
}
