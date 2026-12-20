//! The W3C RDFC-1.0 test suite (pinned in `suites/PINS`) through cz-jsonld's bounded
//! canonicalization (m0-pinned-jsonld task 4.2): evaluation tests compare canonical N-Quads, map
//! tests compare issued identifiers, and the negative (poison) test must hit the HNDQ bound.
// Reads the suite from disk at run time: native only (cross_target.rs covers wasm32).
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use cz_jsonld::{CanonHash, Dataset, JsonLdError, Limits, canonicalize, issued_labels};
use std::collections::BTreeMap;
use std::path::PathBuf;

// @tg: [[openspec:pinned-jsonld#Canonicalization conformance]]
#[test]
fn rdfc_suite() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/suites/rdf-canon/tests");
    let read = |p: &str| std::fs::read_to_string(dir.join(p)).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&read("manifest.jsonld")).unwrap();
    let limits = Limits::default();
    let (mut passed, mut failed) = (0usize, Vec::new());
    let entries = manifest["entries"].as_array().unwrap();
    for t in entries {
        let id = t["id"].as_str().unwrap();
        let hash = if t["hashAlgorithm"] == "SHA384" {
            CanonHash::Sha384
        } else {
            CanonHash::Sha256
        };
        let input = Dataset::from_quads(
            oxttl::NQuadsParser::new()
                .for_slice(read(t["action"].as_str().unwrap()).as_bytes())
                .collect::<Result<_, _>>()
                .unwrap(),
        );
        let ok = match t["type"].as_str().unwrap() {
            "rdfc:RDFC10EvalTest" => {
                canonicalize(&input, hash, &limits).ok()
                    == Some(read(t["result"].as_str().unwrap()))
            }
            "rdfc:RDFC10MapTest" => {
                let want: BTreeMap<String, String> =
                    serde_json::from_str(&read(t["result"].as_str().unwrap())).unwrap();
                issued_labels(&input, hash, &limits).ok() == Some(want)
            }
            "rdfc:RDFC10NegativeEvalTest" => matches!(
                canonicalize(&input, hash, &limits),
                Err(JsonLdError::CanonicalizationLimit { .. })
            ),
            other => panic!("{id}: unknown test type {other}"),
        };
        if ok {
            passed += 1
        } else {
            failed.push(id.to_owned())
        }
    }
    println!("rdfc: {passed}/{} passed", entries.len());
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(passed, entries.len());
}
