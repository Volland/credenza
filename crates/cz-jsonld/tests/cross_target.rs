//! Native and wasm32 agree (m0-pinned-jsonld task 4.3): every corpus document gives the same
//! canonical N-Quads, or the same error, on both targets. The corpus and its results are frozen in
//! `vectors/corpus.json` and `vectors/corpus-expected.txt`; both targets compare against them, so
//! agreeing with the file on each target means agreeing with each other.
//!
//! Corpus: the W3C JSON-LD toRdf inputs with the suite's context files (pinned by hash), the
//! RDFC-1.0 inputs, and the `eddsa-rdfc-2022` documents. Refreeze after a deliberate change with
//! `CZ_FREEZE=1 cargo test -p cz-jsonld --test cross_target -- --ignored corpus_freeze`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

mod common;

use common::MapStore;
use cz_jsonld::{
    CanonHash, Dataset, ExpandOptions, Limits, canonicalize, expand_document, sha256, to_dataset,
};
use wasm_bindgen_test::wasm_bindgen_test;

const CORPUS: &str = include_str!("vectors/corpus.json");
const EXPECTED: &str = include_str!("vectors/corpus-expected.txt");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One result line: `name<TAB>sha256 of the canonical N-Quads` or `name<TAB>error: …`.
fn run_corpus(corpus: &serde_json::Value) -> Vec<String> {
    let mut store = MapStore::with_examples();
    let mut pins = common::pins_with_examples();
    for (url, text) in corpus["contexts"].as_object().unwrap() {
        let bytes = text.as_str().unwrap().as_bytes();
        store.put(url, bytes);
        pins = pins.with(url, sha256(bytes));
    }
    // Suite inputs are also used as contexts by other tests: pin each under its own URL.
    for d in corpus["documents"].as_array().unwrap() {
        if let Some(url) = d["url"].as_str() {
            let bytes = d["input"].as_str().unwrap().as_bytes();
            store.put(url, bytes);
            pins = pins.with(url, sha256(bytes));
        }
    }
    let limits = Limits::default();
    corpus["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let name = d["name"].as_str().unwrap();
            let input = d["input"].as_str().unwrap().as_bytes();
            let hash = if d["sha384"] == true {
                CanonHash::Sha384
            } else {
                CanonHash::Sha256
            };
            let out = match d["kind"].as_str().unwrap() {
                "nquads" => nquads(input)
                    .and_then(|ds| canonicalize(&ds, hash, &limits).map_err(|e| e.to_string())),
                _ => {
                    let opts = ExpandOptions {
                        base: d["base"].as_str().map(str::to_owned),
                        expand_context: d["expandContext"].as_str().map(str::to_owned),
                        json_ld_1_0: d["jsonLd10"] == true,
                    };
                    expand_document(input, &store, &pins, &limits, &opts)
                        .and_then(|x| to_dataset(x, &limits))
                        .and_then(|ds| canonicalize(&ds, hash, &limits))
                        .map_err(|e| e.to_string())
                }
            };
            match out {
                Ok(n) => format!("{name}\t{}", hex(&sha256(n.as_bytes()))),
                Err(e) => format!("{name}\terror: {e}"),
            }
        })
        .collect()
}

fn nquads(input: &[u8]) -> Result<Dataset, String> {
    oxttl::NQuadsParser::new()
        .for_slice(input)
        .collect::<Result<_, _>>()
        .map(Dataset::from_quads)
        .map_err(|e| format!("N-Quads: {e}"))
}

// @tg: verifies:: [[openspec:pinned-jsonld#Native and wasm32 agree#Cross-target corpus]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cross_target_corpus() {
    let corpus: serde_json::Value = serde_json::from_str(CORPUS).unwrap();
    let got = run_corpus(&corpus);
    let want: Vec<&str> = EXPECTED.lines().collect();
    assert_eq!(
        got.len(),
        want.len(),
        "corpus and expected results differ in length"
    );
    let mismatches: Vec<_> = got
        .iter()
        .zip(&want)
        .filter(|(g, w)| g.as_str() != **w)
        .map(|(g, w)| format!("got {g}\nwant {w}"))
        .collect();
    let target = if cfg!(target_arch = "wasm32") {
        "wasm32"
    } else {
        "native"
    };
    let line = format!(
        "cross-target ({target}): {} documents, {} mismatches",
        got.len(),
        mismatches.len()
    );
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_test::console_log!("{line}");
    #[cfg(not(target_arch = "wasm32"))]
    println!("{line}");
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Rebuild the corpus from the pinned suites and record native results (run deliberately only).
#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "writes the frozen corpus; run with CZ_FREEZE=1"]
fn corpus_freeze() {
    use std::path::Path;
    assert_eq!(
        std::env::var("CZ_FREEZE").as_deref(),
        Ok("1"),
        "set CZ_FREEZE=1"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let read = |p: &Path| std::fs::read_to_string(p).unwrap();
    let mut docs = Vec::new();
    let mut contexts = serde_json::Map::new();

    let jl = root.join("suites/json-ld-api/tests");
    let m: serde_json::Value =
        serde_json::from_str(&read(&jl.join("toRdf-manifest.jsonld"))).unwrap();
    let base = m["baseIri"].as_str().unwrap();
    let mut inputs = std::collections::BTreeSet::new();
    for t in m["sequence"].as_array().unwrap() {
        let input = t["input"].as_str().unwrap();
        inputs.insert(input.to_owned());
        let opt = &t["option"];
        docs.push(serde_json::json!({
            "name": format!("toRdf{}", t["@id"].as_str().unwrap()),
            "kind": "jsonld",
            "url": format!("{base}{input}"),
            "input": read(&jl.join(input)),
            "base": opt["base"].as_str().map_or(format!("{base}{input}"), str::to_owned),
            "expandContext": opt["expandContext"].as_str().map(|c| format!("{base}{c}")),
            "jsonLd10": opt["processingMode"] == "json-ld-1.0",
        }));
    }
    let mut files = Vec::new();
    let mut dirs = vec![jl.join("toRdf")];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p)
            } else {
                files.push(p)
            }
        }
    }
    files.sort();
    for p in files {
        let rel = p
            .strip_prefix(&jl)
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        let is_json = rel.ends_with(".jsonld") || rel.ends_with(".json");
        if is_json && !rel.ends_with("-out.jsonld") && !inputs.contains(&rel) {
            contexts.insert(format!("{base}{rel}"), read(&p).into());
        }
    }

    let rc = root.join("suites/rdf-canon/tests");
    let m: serde_json::Value = serde_json::from_str(&read(&rc.join("manifest.jsonld"))).unwrap();
    for t in m["entries"].as_array().unwrap() {
        docs.push(serde_json::json!({
            "name": format!("rdfc10{}", t["id"].as_str().unwrap()),
            "kind": "nquads",
            "input": read(&rc.join(t["action"].as_str().unwrap())),
            "sha384": t["hashAlgorithm"] == "SHA384",
        }));
    }

    for f in ["unsigned.json", "proofConfigDataInt.json"] {
        docs.push(serde_json::json!({
            "name": format!("eddsa-rdfc-2022/{f}"),
            "kind": "jsonld",
            "input": read(&root.join("vectors/eddsa-rdfc-2022").join(f)),
        }));
    }

    let corpus = serde_json::json!({
        "comment": "Generated by tests/cross_target.rs corpus_freeze from the suites pinned in tests/suites/PINS and the eddsa-rdfc-2022 vectors. Do not edit.",
        "contexts": contexts,
        "documents": docs,
    });
    let text = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    std::fs::write(root.join("vectors/corpus.json"), &text).unwrap();
    let results = run_corpus(&corpus);
    std::fs::write(
        root.join("vectors/corpus-expected.txt"),
        results.join("\n") + "\n",
    )
    .unwrap();
    println!(
        "froze {} documents, {} contexts",
        results.len(),
        corpus["contexts"].as_object().unwrap().len()
    );
}
