//! The `eddsa-rdfc-2022` example of the pinned Data Integrity EdDSA Cryptosuites v1.0
//! Recommendation: canonical N-Quads of the document and of the proof configuration, and their
//! SHA-256 (m0-pinned-jsonld task 4.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{MapStore, pins_with_examples, unhex};
use cz_jsonld::{CanonHash, Limits, canonical_nquads, sha256};
use wasm_bindgen_test::wasm_bindgen_test;

const DIR: &str = "vectors/eddsa-rdfc-2022";

// @tg: verifies:: [[openspec:pinned-jsonld#Canonicalization conformance#Data Integrity vector]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn eddsa_rdfc_2022_example() {
    let store = MapStore::with_examples();
    let pins = pins_with_examples();
    let canon = |doc: &[u8]| {
        canonical_nquads(doc, &store, &pins, &Limits::default(), CanonHash::Sha256).unwrap()
    };
    let doc = canon(include_bytes!("vectors/eddsa-rdfc-2022/unsigned.json"));
    assert_eq!(
        doc,
        include_str!("vectors/eddsa-rdfc-2022/canonDocDataInt.txt"),
        "{DIR}: document"
    );
    let proof = canon(include_bytes!(
        "vectors/eddsa-rdfc-2022/proofConfigDataInt.json"
    ));
    assert_eq!(
        proof,
        include_str!("vectors/eddsa-rdfc-2022/proofCanonDataInt.txt"),
        "{DIR}: proof"
    );
    let combined = unhex(include_str!(
        "vectors/eddsa-rdfc-2022/combinedHashDataInt.txt"
    ));
    assert_eq!(combined[..32], sha256(proof.as_bytes()));
    assert_eq!(combined[32..], sha256(doc.as_bytes()));
}
