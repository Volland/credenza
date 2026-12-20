//! W3C JSON-LD 1.1 expansion tests (pinned in `suites/PINS`) through cz-jsonld's own pinned path
//! (m0-pinned-jsonld task 4.1): every file of the suite is a context store entry pinned by its
//! hash, so a test's contexts load exactly like Credenza's pinned contexts, and nothing else does.
// Reads the suite from disk at run time: native only (cross_target.rs covers wasm32).
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

mod common;

use common::MapStore;
use cz_jsonld::{ExpandOptions, ExpandedDocument, Limits, PinManifest, expand_document, sha256};
use json_ld::syntax::Parse as _;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn suite() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/suites/json-ld-api/tests")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "jsonld" || x == "json") {
            out.push(p);
        }
    }
}

fn exclusions() -> BTreeMap<String, String> {
    let t: toml::Table = toml::from_str(include_str!("suites/expansion-exclusions.toml")).unwrap();
    t["exclude"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let reason = e["reason"].as_str().unwrap();
            assert!(!reason.is_empty());
            (e["id"].as_str().unwrap().to_owned(), reason.to_owned())
        })
        .collect()
}

// @tg: verifies:: [[openspec:pinned-jsonld#Expansion conformance#Test suite run]]
#[test]
fn expansion_suite() {
    let dir = suite();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("expand-manifest.jsonld")).unwrap())
            .unwrap();
    let base = manifest["baseIri"].as_str().unwrap();
    let (mut store, mut pins) = (MapStore::default(), PinManifest::default());
    let mut files = Vec::new();
    walk(&dir, &mut files);
    for f in &files {
        let url = format!("{base}{}", f.strip_prefix(&dir).unwrap().to_str().unwrap());
        let bytes = std::fs::read(f).unwrap();
        pins = pins.with(&url, sha256(&bytes));
        store.put(&url, &bytes);
    }
    let excluded = exclusions();
    let limits = Limits::default();
    let (mut passed, mut other_code, mut failed) = (0usize, Vec::new(), Vec::new());
    for t in manifest["sequence"].as_array().unwrap() {
        let id = t["@id"].as_str().unwrap();
        let input_url = format!("{base}{}", t["input"].as_str().unwrap());
        let opt = &t["option"];
        let opts = ExpandOptions {
            base: Some(
                opt["base"]
                    .as_str()
                    .map_or(input_url.clone(), str::to_owned),
            ),
            expand_context: opt["expandContext"].as_str().map(|c| format!("{base}{c}")),
            json_ld_1_0: opt["processingMode"] == "json-ld-1.0",
        };
        let got = expand_document(&store.docs[&input_url], &store, &pins, &limits, &opts);
        if let Some(reason) = excluded.get(id) {
            if id == "#t0131" {
                let e = got.expect_err("the #t0131 construct is refused");
                assert!(e.to_string().contains("unsupported"), "{id}: {e}");
            }
            let _ = reason;
            continue;
        }
        let negative = t["@type"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "jld:NegativeEvaluationTest");
        let r: Result<(), String> = match (negative, got) {
            (true, Err(e)) => {
                let want = t["expectErrorCode"].as_str().unwrap_or("");
                if !e.to_string().ends_with(want) {
                    other_code.push(format!("{id}: {e}, W3C code {want}"));
                }
                Ok(())
            }
            (true, Ok(_)) => Err(format!("expanded; expected {}", t["expectErrorCode"])),
            (false, Err(e)) => Err(e.to_string()),
            (false, Ok(doc)) => {
                let text =
                    std::fs::read_to_string(dir.join(t["expect"].as_str().unwrap())).unwrap();
                let (json, _) = json_ld::syntax::Value::parse_str(&text).unwrap();
                let want = <ExpandedDocument as json_ld::TryFromJson<_, _>>::try_from_json_in(
                    json_ld::rdf_types::vocabulary::no_vocabulary_mut(),
                    json,
                )
                .unwrap();
                if doc == want {
                    Ok(())
                } else {
                    Err("output differs".into())
                }
            }
        };
        match r {
            Ok(()) => passed += 1,
            Err(e) => failed.push(format!("{id}: {e}")),
        }
    }
    let total = manifest["sequence"].as_array().unwrap().len() - excluded.len();
    println!(
        "expansion: {passed}/{total} passed, {} excluded, {} rejected under another W3C code",
        excluded.len(),
        other_code.len()
    );
    assert!(failed.is_empty(), "{failed:#?}");
    assert_eq!(passed, total);
}
